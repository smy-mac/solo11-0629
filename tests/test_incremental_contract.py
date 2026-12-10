"""Regression coverage for the throughput-optimized incremental interface.

These vectors pin the externally observable feed/drain/finish contract that the
byte-at-a-time fast path must preserve: arbitrary bit slices, queue backpressure,
per-call closure limits, tightened global limits, failure-then-drain-then-reset
and bounded working memory independent of cumulative input.
"""
import io
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from bitstuffed_link_frames import CodecError, Decoder, Limits, decode_capture, encode_records
import reference as ref

CLI = [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m', 'bitstuffed_link_frames']
ROOT = Path(__file__).resolve().parents[1]
GOLD = bytes.fromhex(
    '424c4631b4000000000000007e0101dff70508f86e1ae31710100000208096869de707')
GOLD_RECORDS = bytes.fromhex('424c5231070000000101ffff0001ff080000000101010000026869')


def drive(decoder, packet, cuts):
    """Feed packet[12:] along an arbitrary list of bit-slice boundaries."""
    data = packet[12:]
    total = int.from_bytes(packet[4:12], 'little')
    bodies = []
    off = 0
    for cut in cuts:
        while off < cut:
            progress = decoder.feed(data, off, min(cut - off, total - off))
            if progress.consumed == 0:
                return bodies, off, progress
            off += progress.consumed
            bodies.extend(decoder.drain())
    return bodies, off, None


class IncrementalContractTests(unittest.TestCase):
    def setUp(self):
        rng = random.Random(2024)
        self.bodies = [
            ref.body(rng.randbytes(rng.randrange(0, 400)), seq=i, address=1 + i)
            for i in range(12)
        ]
        self.line = ref.wire(self.bodies)
        self.packet = ref.capture(self.line)
        self.total = len(self.line)

    def test_cross_slice_flags_and_padding_zeros(self):
        # Representative cuts around byte/flag boundaries, plus hostile small
        # schedules that split flags (8 bits) and outer padding zeros astray.
        cuts = sorted(set([0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 127, 128,
                           129, 255, 256, 257, self.total - 1, self.total]))
        for cut in cuts:
            decoder = Decoder()
            bodies, off, stalled = drive(decoder, self.packet, [cut, self.total])
            self.assertIsNone(stalled, cut)
            self.assertEqual(off, self.total)
            decoder.finish()
            self.assertEqual(bodies, self.bodies, cut)
            self.assertEqual(decoder.diagnostics()['valid_bits'], self.total)
        for step in (1, 2, 3, 5, 7, 9, 11, 13):
            schedule = sorted(set(list(range(0, self.total, step)) + [self.total]))
            decoder = Decoder()
            bodies, _, stalled = drive(decoder, self.packet, schedule)
            self.assertIsNone(stalled)
            decoder.finish()
            self.assertEqual(bodies, self.bodies, step)
            self.assertFalse(decoder.diagnostics()['lossy'])

    def test_queue_full_leaves_input_unconsumed(self):
        body = ref.body()
        segment = ref.frame(body) + ref.FLAG
        line = ref.FLAG + segment * 10
        packet = ref.octets(line)
        decoder = Decoder(limits=Limits(queue=1))
        first = decoder.feed(packet, 0, len(line))
        expected = 8 + len(segment)
        # The first validated frame fills the queue and stops at its boundary.
        self.assertEqual(first.consumed, expected)
        # One validated frame is queued; the next starting bit must not be
        # consumed while the queue is full.
        self.assertEqual(decoder.feed(packet, expected, 1).consumed, 0)
        self.assertEqual(decoder.drain(), (body,))
        rest = []
        off = expected
        while off < len(line):
            progress = decoder.feed(packet, off, len(line) - off)
            off += progress.consumed
            rest.extend(decoder.drain())
        decoder.finish()
        self.assertEqual(rest, [body] * 9)

    def test_failed_nonempty_closure_hits_single_call_closure_limit(self):
        failed_closures = ref.FLAG + ('01' + ref.FLAG) * 9
        packet = ref.octets(failed_closures)
        strict = Decoder()
        with self.assertRaises(CodecError) as error:
            strict.feed(packet, 0, len(failed_closures))
        self.assertEqual(error.exception.category, 'alignment')
        recovering = Decoder(recover=True)
        progress = recovering.feed(packet, 0, len(failed_closures))
        self.assertEqual((progress.reason, progress.consumed), ('closures', 88))
        self.assertEqual(recovering.diagnostics()['errors'], {'alignment': 8})
        recovering.finish()

    def test_tightened_global_limits_still_fail_at_frozen_positions(self):
        large = ref.body(bytes(40))
        small = ref.body()
        packet = ref.capture(ref.wire([large, small]))
        for limits, category in [(Limits(candidate=75), 'candidate_limit'),
                                 (Limits(expanded_frame=8), 'frame_limit')]:
            with self.subTest(category=category):
                result = decode_capture(io.BytesIO(packet), recover=True, limits=limits)
                self.assertEqual(result['errors'], {category: 1})
                self.assertEqual(result['recovered_frames'], 1)
        for limits, category in [(Limits(expanded_total=7), 'expanded_budget'),
                                 (Limits(scan_bits=5, candidate=75), 'scan_budget'),
                                 (Limits(frames=0), 'frame_budget'),
                                 (Limits(records_bytes=4), 'records_budget'),
                                 (Limits(line_bits=10), 'line_budget')]:
            with self.subTest(category=category), self.assertRaises(CodecError) as error:
                decode_capture(io.BytesIO(packet), recover=True, limits=limits)
            self.assertEqual(error.exception.category, category)

    def test_validated_frames_drain_after_failure_then_reset_reuses_instance(self):
        good = ref.body()
        invalid = ref.stuff(ref.bits(good + b'\0\0'))
        line = ref.wire([good]) + invalid + ref.FLAG
        packet = ref.octets(line)
        decoder = Decoder()
        with self.assertRaises(CodecError) as error:
            decoder.feed(packet, 0, len(line))
        self.assertEqual(error.exception.category, 'crc')
        self.assertEqual(decoder.state, 'failed')
        # Independently validated frames survive the failure and remain drainable.
        self.assertEqual(decoder.drain(), (good,))
        self.assertEqual(decoder.drain(), ())
        # A reset instance accepts a fresh, fully legal capture.
        decoder.reset()
        self.assertEqual(decoder.offset, 0)
        fresh = ref.capture(ref.wire([good, good]))
        again, _, stalled = drive(decoder, fresh, [len(ref.wire([good, good]))])
        self.assertIsNone(stalled)
        decoder.finish()
        self.assertEqual(again, [good, good])
        self.assertFalse(decoder.diagnostics()['lossy'])

    def test_working_memory_does_not_grow_with_cumulative_slices(self):
        # Many tiny slices over a long legal stream: retained buffers stay at
        # the bounded candidate/queue size regardless of cumulative input.
        rng = random.Random(7)
        bodies = [ref.body(rng.randbytes(128), seq=i) for i in range(64)]
        packet = ref.capture(ref.wire(bodies))
        total = len(ref.wire(bodies))
        data = packet[12:]
        decoder = Decoder(limits=Limits(queue=2))
        off = 0
        peak_candidate = 0
        while off < total:
            progress = decoder.feed(data, off, min(7, total - off))
            off += progress.consumed
            decoder.drain()
            peak_candidate = max(peak_candidate, len(decoder.body))
        decoder.finish()
        self.assertLessEqual(peak_candidate, decoder.limits.expanded_frame)
        self.assertEqual(decoder.diagnostics()['recovered_frames'], 64)


class FrozenByteIdentityTests(unittest.TestCase):
    def test_published_bytes_and_valid_bits_match_frozen_golden(self):
        packed = io.BytesIO()
        stats = encode_records(io.BytesIO(GOLD_RECORDS), packed.write)
        self.assertEqual(stats['valid_bits'], 180)
        self.assertEqual(packed.getvalue(), GOLD[12:])
        # Round trip preserves record order and frame bytes exactly.
        restored = io.BytesIO()
        result = decode_capture(io.BytesIO(GOLD), restored.write)
        self.assertEqual(restored.getvalue(), GOLD_RECORDS)
        self.assertEqual(result['output']['sha256'],
                         __import__('hashlib').sha256(GOLD_RECORDS).hexdigest())

    def test_mixed_payload_kinds_are_byte_stable(self):
        # The four workload families must serialize identically regardless of
        # which internal path (table fast path vs per-bit fallback) is taken.
        rng = random.Random(67193)
        families = [
            bytes([0x11]) * 256,
            b'\xff' * 256,
            rng.randbytes(256),
            bytes(range(256)),
        ]
        for payload in families:
            bodies = [ref.body(payload, seq=i, address=1) for i in range(4)]
            records = ref.records(bodies)
            packed = io.BytesIO()
            stats = encode_records(io.BytesIO(records), packed.write)
            expected = ref.capture(ref.wire(bodies))
            self.assertEqual(packed.getvalue(), expected[12:])
            self.assertEqual(stats['valid_bits'], len(ref.wire(bodies)))
            self.assertEqual(ref.interpret(expected), bodies)


class PublicationSequenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)

    def cli(self, *args):
        return subprocess.run(CLI + list(map(str, args)), cwd=ROOT,
                              capture_output=True, timeout=20)

    def test_tail_bytes_block_recovery_until_removed(self):
        good = ref.body(b'next')
        bad = ref.stuff(ref.bits(ref.body() + b'\0\0'))
        clean = ref.capture(ref.wire([good]))
        damaged = ref.capture(ref.FLAG + bad + ref.wire([good]))
        source_clean = self.folder / 'clean.blf'
        source_tail = self.folder / 'tail.blf'
        source_damaged = self.folder / 'damaged.blf'
        target = self.folder / 'out.blr'
        source_clean.write_bytes(clean)
        source_tail.write_bytes(damaged + b'\x00\x05')
        source_damaged.write_bytes(damaged)
        # First successful publication to the same target.
        first = self.cli('decode', source_clean, '--output', target)
        self.assertEqual(first.returncode, 0, first.stderr)
        first_bytes = target.read_bytes()
        # Damaged capture plus trailing bytes fails even under recovery; the
        # first publication's bytes must remain untouched.
        second = self.cli('decode', source_tail, '--output', target, '--recover')
        self.assertEqual(second.returncode, 1, second.stdout)
        self.assertEqual(json.loads(second.stderr)['category'], 'trailing')
        self.assertEqual(target.read_bytes(), first_bytes)
        # Tail removed: recovery publishes the complete surviving frame and
        # reports the loss from the local bad frame.
        third = self.cli('decode', source_damaged, '--output', target, '--recover')
        self.assertEqual(third.returncode, 0, third.stderr)
        result = json.loads(third.stdout)
        self.assertTrue(result['lossy'])
        self.assertEqual(result['errors'], {'crc': 1})
        self.assertEqual(result['recovered_frames'], 1)
        self.assertEqual(target.read_bytes(), ref.records([good]))


if __name__ == '__main__':
    unittest.main()
