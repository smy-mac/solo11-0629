import io
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from bitstuffed_link_frames import CodecError, Decoder, Limits, crc16, decode_capture, encode_records
import reference as ref

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m', 'bitstuffed_link_frames']
GOLD = bytes.fromhex('424c4631b4000000000000007e0101dff70508f86e1ae31710100000208096869de707')
GOLD_RECORDS = bytes.fromhex('424c5231070000000101ffff0001ff080000000101010000026869')


def supply(decoder, packet, start, size):
    bodies = []
    while size:
        progress = decoder.feed(packet, start, size)
        start += progress.consumed
        size -= progress.consumed
        bodies.extend(decoder.drain())
    return bodies


class LineTests(unittest.TestCase):
    def test_golden_and_every_cut(self):
        self.assertEqual(crc16(b'123456789'), 0x906e)
        self.assertEqual(ref.crc(b'123456789'), 0x906e)
        self.assertEqual(ref.stuff('1111111'), '11111011')
        bodies = ref.read_records(GOLD_RECORDS)
        self.assertEqual(ref.capture(ref.wire(bodies)), GOLD)
        packed = io.BytesIO()
        stats = encode_records(io.BytesIO(GOLD_RECORDS), packed.write)
        self.assertEqual(stats['valid_bits'], 180)
        self.assertEqual(packed.getvalue(), GOLD[12:])
        self.assertEqual(ref.interpret(GOLD), bodies)
        for cut in range(181):
            decoder = Decoder()
            got = supply(decoder, GOLD[12:], 0, cut)
            got.extend(supply(decoder, GOLD[12:], cut, 180 - cut))
            decoder.finish()
            self.assertEqual(got, bodies, cut)

    def test_tail_stuffing_and_recovery(self):
        # Choose a body whose CRC ends with an inserted zero.
        body = ref.body()
        self.assertEqual(ref.crc(body), 0xf8e0)
        self.assertTrue(ref.frame(body).endswith('111110'))
        good = ref.body(b'next')
        line = ref.FLAG + ref.frame(body) + ref.FLAG
        decoder = Decoder()
        a = len(line) - 9
        self.assertEqual(supply(decoder, ref.octets(line), 0, a), [])
        self.assertEqual(supply(decoder, ref.octets(line), a, len(line) - a), [body])
        decoder.finish()
        damaged = line[:a] + ref.FLAG + ref.frame(good) + ref.FLAG
        self.check_recovery(damaged, 'stuffing', [good], a)

    def check_recovery(self, line, category, bodies, offset=None):
        packet = ref.capture(line)
        with self.assertRaises(CodecError) as error:
            decode_capture(io.BytesIO(packet))
        self.assertEqual(error.exception.category, category)
        actual = io.BytesIO()
        result = decode_capture(io.BytesIO(packet), actual.write, recover=True)
        self.assertEqual(actual.getvalue(), ref.records(bodies))
        self.assertTrue(result['lossy'])
        self.assertEqual(result['errors'], {category: 1})
        if offset is not None:
            self.assertEqual(result['first_error']['offset'], offset)
        for cut in range(len(line) + 1) if len(line) < 200 else (1, 7, 9, len(line) - 1):
            decoder = Decoder(recover=True)
            got = supply(decoder, packet[12:], 0, cut)
            got += supply(decoder, packet[12:], cut, len(line) - cut)
            decoder.finish()
            self.assertEqual(got, bodies)
            self.assertEqual(decoder.diagnostics(), {k: v for k, v in result.items() if k != 'output'})

    def test_abort_idle_noise_and_eof(self):
        good = ref.body(b'ok')
        suffix = ref.wire([good])
        self.check_recovery(ref.FLAG + '0' + '1' * 19 + '0010' * 250 + suffix,
                            'abort', [good], 15)
        self.check_recovery(ref.FLAG + '1' * 7 + suffix, 'abort', [good], 14)
        self.check_recovery(ref.FLAG + '1' * 6 + '00' + suffix, 'stuffing', [good], 14)
        self.check_recovery('0010' * 300 + suffix, 'noise', [good], 0)
        self.check_recovery(ref.FLAG + '010', 'truncated', [], 11)
        self.check_recovery('01010', 'truncated', [], 5)
        for line in ['', '1' * 26, ref.FLAG * 3 + '1' * 15, '1' * 15 + suffix]:
            result = decode_capture(io.BytesIO(ref.capture(line)))
            self.assertFalse(result['lossy'])
            self.assertEqual(result['idle_runs'], int('1' * 15 in line))

    def test_malformed_frames_with_recomputed_crc(self):
        good = ref.body()
        bad = b'\x01\x81\x00\x00\x00\x00\x00'
        group = b'\x01\x01\x00'
        for _ in range(5):
            group = b'\x02' + ref.leb(len(group)) + group
        invalid = [
            (ref.frame(bad), 'noncanonical_length'),
            (ref.frame(ref.body(attrs=group)), 'depth_limit'),
            (ref.frame(ref.body(attrs=b'\x02\x02\x01')), 'body_length'),
            (ref.frame(good + b'\x00'), 'body_length'),
            (ref.stuff(ref.bits(good + b'\x00\x00')), 'crc'),
        ]
        for raw, category in invalid:
            with self.subTest(category=category):
                self.check_recovery(ref.FLAG + raw + ref.wire([good]), category, [good], 8 + len(raw))
        nested = ref.body(attrs=b'\x01\x02\x00\x02\x03\x01\x01\x00\x01\x03\x00', address=16383)
        self.assertEqual(decode_capture(io.BytesIO(ref.capture(ref.wire([nested]))))['recovered_frames'], 1)

    def test_feed_work_queue_and_reset(self):
        body = ref.body()
        segment = ref.frame(body) + ref.FLAG
        line = ref.FLAG + segment * 10
        packet = ref.octets(line)
        one = Decoder(limits=Limits(queue=1))
        two = Decoder()
        expected = 8 + len(segment)
        self.assertEqual(one.feed(packet, 0, len(line)).consumed, expected)
        self.assertEqual(one.feed(packet, expected, 1).consumed, 0)
        self.assertEqual(two.feed(packet, 0, len(line)).reason, 'closures')
        self.assertEqual(len(two.drain()), 8)
        self.assertEqual(one.drain(), (body,))
        self.assertEqual(supply(one, packet, expected, len(line) - expected), [body] * 9)
        one.finish()
        self.assertEqual(supply(two, packet, 8 + 8 * len(segment), 2 * len(segment)), [body] * 2)
        two.finish()
        one.reset()
        with self.assertRaises(CodecError):
            one.feed(b'', 0, 1)
        self.assertEqual(one.state, 'failed')
        with self.assertRaises(RuntimeError):
            one.finish()
        one.reset()
        self.assertEqual(one.offset, 0)
        self.assertEqual(supply(one, packet, 0, expected), [body])
        one.finish()
        short = Decoder(limits=Limits(feed_bits=5))
        self.assertEqual(short.feed(packet, 0, len(line)).reason, 'work')
        self.assertEqual(short.offset, 5)
        failed_closures = ref.FLAG + ('01' + ref.FLAG) * 9
        recovering = Decoder(recover=True)
        progress = recovering.feed(ref.octets(failed_closures), 0, len(failed_closures))
        self.assertEqual((progress.reason, progress.consumed), ('closures', 88))
        self.assertEqual(recovering.diagnostics()['errors'], {'alignment': 8})

    def test_limits_and_deadline(self):
        small = ref.body()
        large = ref.body(bytes(40))
        data = ref.capture(ref.wire([large, small]))
        for limits, category in [(Limits(candidate=75), 'candidate_limit'),
                                 (Limits(expanded_frame=8), 'frame_limit')]:
            with self.subTest(category=category):
                result = decode_capture(io.BytesIO(data), recover=True, limits=limits)
                self.assertEqual(result['errors'], {category: 1})
                self.assertEqual(result['recovered_frames'], 1)
        for limits, category in [(Limits(expanded_total=7), 'expanded_budget'),
                                 (Limits(scan_bits=5, candidate=75), 'scan_budget'),
                                 (Limits(frames=0), 'frame_budget'),
                                 (Limits(records_bytes=4), 'records_budget'),
                                 (Limits(line_bits=10), 'line_budget')]:
            with self.subTest(category=category), self.assertRaises(CodecError) as error:
                decode_capture(io.BytesIO(data), recover=True, limits=limits)
            self.assertEqual(error.exception.category, category)
        decoder = Decoder(deadline=time.monotonic() - 1)
        with self.assertRaises(CodecError) as error:
            decoder.finish()
        self.assertEqual(error.exception.category, 'deadline')
        self.assertEqual(decoder.state, 'failed')
        decoder.reset()
        decoder.finish()

    def test_validated_queue_survives_strict_failure(self):
        good = ref.body()
        invalid = ref.stuff(ref.bits(good + b'\0\0'))
        line = ref.wire([good]) + invalid + ref.FLAG
        decoder = Decoder()
        with self.assertRaises(CodecError) as error:
            decoder.feed(ref.octets(line), 0, len(line))
        self.assertEqual(error.exception.category, 'crc')
        self.assertEqual(decoder.state, 'failed')
        self.assertEqual(decoder.drain(), (good,))
        self.assertEqual(decoder.drain(), ())
        decoder.reset()
        self.assertFalse(decoder.diagnostics()['lossy'])
        decoder.finish()

    def test_length_preflight_and_output_budget(self):
        class HeaderOnly(io.BytesIO):
            def read(self, size):
                if self.tell() == len(self.getvalue()):
                    raise AssertionError('read beyond an oversized declaration')
                return super().read(size)

        with self.assertRaises(CodecError) as error:
            decode_capture(HeaderOnly(b'BLF1' + b'\xff' * 8))
        self.assertEqual(error.exception.category, 'line_budget')
        with self.assertRaises(CodecError) as error:
            encode_records(HeaderOnly(b'BLR1' + (400).to_bytes(4, 'little')), io.BytesIO().write,
                           limits=Limits(records_bytes=100))
        self.assertEqual(error.exception.category, 'records_budget')
        sink = io.BytesIO()
        with self.assertRaises(CodecError) as error:
            decode_capture(io.BytesIO(GOLD), sink.write, limits=Limits(records_bytes=15))
        self.assertEqual(error.exception.category, 'records_budget')
        self.assertEqual(sink.getvalue(), ref.records(ref.read_records(GOLD_RECORDS)[:1]))
        packed = io.BytesIO()
        summary = encode_records(io.BytesIO(b'BLR1'), packed.write)
        self.assertEqual(summary['valid_bits'], 0)
        self.assertEqual(packed.getvalue(), b'')
        self.assertEqual(decode_capture(io.BytesIO(ref.capture('')))['output']['records'], 0)

    def test_outer_envelopes(self):
        cases = [(b'FAIL' + GOLD[4:], 'magic'), (GOLD[:9], 'truncated'),
                 (GOLD[:-1], 'truncated'), (GOLD + b'\0', 'trailing'),
                 (GOLD[:-1] + bytes([GOLD[-1] | 128]), 'padding'),
                 (b'BLF1' + b'\xff' * 8, 'line_budget')]
        for packet, category in cases:
            with self.subTest(category=category), self.assertRaises(CodecError) as error:
                decode_capture(io.BytesIO(packet), recover=True)
            self.assertEqual(error.exception.category, category)
        for packet, category in [(b'FAIL', 'magic'), (b'BLR1\x01', 'truncated'),
                                 (GOLD_RECORDS[:-1], 'truncated'),
                                 (b'BLR1' + b'\xff' * 4, 'frame_limit')]:
            with self.subTest(category=category), self.assertRaises(CodecError) as error:
                encode_records(io.BytesIO(packet), io.BytesIO().write)
            self.assertEqual(error.exception.category, category)


class FileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.source = self.folder / 'input'
        self.output = self.folder / 'output'

    def cli(self, *args):
        return subprocess.run(CLI + list(map(str, args)), cwd=ROOT, capture_output=True, timeout=10)

    def test_pipe_short_reads_and_real_eof(self):
        for verb, data, expected in [('encode', GOLD_RECORDS, GOLD), ('decode', GOLD, GOLD_RECORDS),
                                     ('verify', GOLD, None)]:
            args = [verb, '-'] if expected is None else [verb, '-', '--output', str(self.output)]
            with subprocess.Popen(CLI + args, cwd=ROOT, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as child:
                try:
                    for byte in data:
                        child.stdin.write(bytes([byte]))
                        time.sleep(0.001)
                    self.assertIsNone(child.poll())
                    out, err = child.communicate(timeout=5)
                    self.assertEqual(child.returncode, 0, err)
                    self.assertEqual(json.loads(out)['output']['records'], 2)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.communicate(timeout=5)
            if expected is not None:
                self.assertEqual(self.output.read_bytes(), expected)

    def test_open_stdin_without_eof_obeys_deadline(self):
        program = (
            'import json, sys; from bitstuffed_link_frames import CodecError, Limits; '
            'from bitstuffed_link_frames.files import run\n'
            'try: run("verify", "-", limits=Limits(seconds=0.25))\n'
            'except CodecError as error:\n'
            ' print(json.dumps(error.diagnostic()), file=sys.stderr); sys.exit(1)\n'
        )
        with subprocess.Popen(CLI[:2] + ['-c', program], cwd=ROOT, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                child.stdin.write(GOLD)
                child.stdin.flush()
                self.assertEqual(child.wait(timeout=5), 1)
                self.assertEqual(child.stdout.read(), b'')
                self.assertEqual(json.loads(child.stderr.read()),
                                 dict(category='deadline', offset=len(GOLD), unit='byte'))
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)

    def test_strict_failure_and_recovered_publication(self):
        good = ref.body(b'next')
        bad = ref.stuff(ref.bits(ref.body() + b'\0\0'))
        self.source.write_bytes(ref.capture(ref.FLAG + bad + ref.wire([good])))
        self.output.write_bytes(b'old')
        result = self.cli('decode', self.source, '--output', self.output)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stderr)['category'], 'crc')
        self.assertEqual(self.output.read_bytes(), b'old')
        result = self.cli('decode', self.source, '--output', self.output, '--recover')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)['lossy'])
        self.assertEqual(self.output.read_bytes(), ref.records([good]))
        self.source.write_bytes(GOLD + b'\0')
        result = self.cli('decode', self.source, '--output', self.output, '--recover')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.output.read_bytes(), ref.records([good]))

    def test_refuse_unsafe_targets(self):
        self.source.write_bytes(GOLD_RECORDS)
        for kind in ('hardlink', 'symlink', 'directory'):
            if kind == 'hardlink':
                os.link(self.source, self.output)
            elif kind == 'symlink':
                self.output.symlink_to(self.source)
            else:
                self.output.mkdir()
            result = self.cli('encode', self.source, '--output', self.output)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stderr)['category'],
                             'same_file' if kind == 'hardlink' else 'output_type')
            if kind == 'directory':
                self.output.rmdir()
            else:
                self.output.unlink()

    def test_sigkill_before_publish_and_restart(self):
        for verb, data, expected in [('encode', GOLD_RECORDS, GOLD), ('decode', GOLD, GOLD_RECORDS)]:
            for previous in (None, b'old output\x00'):
                with self.subTest(verb=verb, previous=previous):
                    self.source.write_bytes(data)
                    self.output.unlink(missing_ok=True)
                    if previous is not None:
                        self.output.write_bytes(previous)
                    ready_read, ready_write = os.pipe()
                    resume_read, resume_write = os.pipe()
                    args = [verb, str(self.source), '--output', str(self.output)]
                    env = dict(os.environ, BLF_TEST_BARRIER_FDS=f'{ready_write},{resume_read}')
                    try:
                        with subprocess.Popen(CLI + args, cwd=ROOT, env=env, pass_fds=(ready_write, resume_read),
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                            try:
                                self.assertTrue(select.select([ready_read], [], [], 8)[0])
                                self.assertEqual(os.read(ready_read, 1), b'R')
                                busy = self.cli(*args)
                                self.assertEqual(busy.returncode, 1, busy.stderr)
                                self.assertEqual(json.loads(busy.stderr)['category'], 'output_busy')
                                os.kill(child.pid, signal.SIGKILL)
                                out, err = child.communicate(timeout=5)
                                self.assertEqual(child.returncode, -signal.SIGKILL, (out, err))
                                self.assertEqual((out, err), (b'', b''))
                            finally:
                                if child.poll() is None:
                                    child.kill()
                                    child.communicate(timeout=5)
                    finally:
                        for fd in (ready_read, ready_write, resume_read, resume_write):
                            os.close(fd)
                    if previous is None:
                        self.assertFalse(self.output.exists())
                    else:
                        self.assertEqual(self.output.read_bytes(), previous)
                    self.assertEqual(len(list(self.folder.glob('.blf-private-*/pending'))), 1)
                    rerun = self.cli(*args)
                    self.assertEqual(rerun.returncode, 0, rerun.stderr)
                    actual = self.output.read_bytes()
                    self.assertEqual(actual, expected)
                    bodies = ref.interpret(actual) if verb == 'encode' else ref.read_records(actual)
                    self.assertEqual(bodies, ref.read_records(GOLD_RECORDS))
                    self.assertEqual(list(self.folder.glob('.blf-private-*/pending')), [])
