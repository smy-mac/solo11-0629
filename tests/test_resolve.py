import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
import unittest

from bitstuffed_link_frames import CodecError, crc16, validate_body
from bitstuffed_link_frames.files import run
import reference as ref

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m', 'bitstuffed_link_frames']


def raw_bits(body):
    return ref.bits(body + struct.pack('<H', ref.crc(body)))


def make_case(bodies, marks, stored_line=None):
    """Build (capture, manifest text, flag positions) for content-relative uncertain marks."""
    line = ref.wire(bodies)
    flags = []
    at = 8
    for body in bodies:
        at += len(ref.frame(body))
        flags.append(at)
        at += 8
    stored = list(line if stored_line is None else stored_line)
    rows = []
    for index, (flag, rels) in enumerate(zip(flags, marks)):
        start = 8 if index == 0 else flags[index - 1] + 8
        absolute = [start + rel for rel in rels]
        if stored_line is None:
            for p in absolute:
                stored[p] = '0'
        rows.append(' '.join(map(str, [flag] + absolute)))
    manifest = ''.join(row + '\n' for row in rows)
    return ref.capture(''.join(stored)), manifest, flags


def find_legal_pair():
    """Two legal bodies whose wires differ in at most four bit positions."""
    for n in range(8, 300):
        base = ref.body(bytes(n), seq=0, address=1)
        if '11111' in raw_bits(base):
            continue
        for p in range(8 * (len(base) - n), 8 * len(base)):
            flipped = bytearray(base)
            flipped[p // 8] ^= 1 << (p % 8)
            flipped = bytes(flipped)
            diff = crc16(base) ^ crc16(flipped)
            positions = [p] + [8 * len(base) + j for j in range(16) if diff >> j & 1]
            if len(positions) <= 4 and '11111' not in raw_bits(flipped):
                return base, flipped, sorted(positions)
    raise AssertionError('no legal pair found')


def find_attr_pair():
    """A legal body and an attribute-illegal variant differing in at most four wire bits."""
    attrs = b'\x01\x01\x00\x01\x02\x00'
    for n in range(8, 300):
        base = ref.body(bytes(n), attrs=attrs, seq=0, address=1)
        if '11111' in raw_bits(base):
            continue
        header = 5 + len(ref.leb(n))
        p = 8 * (header + 4) + 1  # second leaf attribute number 0x02 -> 0x00
        flipped = bytearray(base)
        flipped[p // 8] ^= 1 << (p % 8)
        flipped = bytes(flipped)
        diff = crc16(base) ^ crc16(flipped)
        positions = [p] + [8 * len(base) + j for j in range(16) if diff >> j & 1]
        if len(positions) <= 4 and '11111' not in raw_bits(flipped):
            return base, flipped, sorted(positions)
    raise AssertionError('no attribute pair found')


class ResolveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.cap = self.folder / 'capture.blf'
        self.man = self.folder / 'manifest.txt'
        self.out = self.folder / 'out.blr'

    def resolve(self, capture, manifest):
        self.cap.write_bytes(capture)
        self.man.write_text(manifest)
        return run('resolve', self.cap, self.out, manifest=self.man)

    def cli(self, *args):
        return subprocess.run(CLI + list(map(str, args)), cwd=ROOT, capture_output=True, timeout=30)

    def test_zero_bit_capture_with_empty_manifest(self):
        result = self.resolve(ref.capture(''), '')
        self.assertEqual(result['frames'], 0)
        self.assertEqual(result['valid_bits'], 0)
        self.assertEqual(result['acceptances'], [])
        self.assertEqual(result['undelivered'], [])
        self.assertEqual(result['output']['records'], 0)
        self.assertEqual(self.out.read_bytes(), b'BLR1')

    def test_clean_capture_without_uncertain_bits(self):
        bodies = [ref.body(b'one'), ref.body(b'two', seq=2), ref.body(bytes(300), seq=3)]
        capture, manifest, flags = make_case(bodies, [[], [], []])
        result = self.resolve(capture, manifest)
        self.assertEqual(result['frames'], 3)
        self.assertEqual(result['delivered_frames'], 3)
        self.assertEqual(result['acceptances'], [1, 1, 1])
        self.assertEqual(result['undelivered'], [])
        self.assertEqual(ref.read_records(self.out.read_bytes()), bodies)

    def test_uncertain_bit_on_stuffing_zero(self):
        body = ref.body(b'\xff' + bytes(40))
        stuff_pos = ref.frame(body).index('111110') + 5
        capture, manifest, flags = make_case([body], [[stuff_pos]])
        line = list(ref.wire([body]))
        line[8 + stuff_pos] = '1'  # stored value carries no priority
        result = self.resolve(ref.capture(''.join(line)), manifest)
        self.assertEqual(result['delivered_frames'], 1)
        self.assertEqual(result['acceptances'], [1])
        self.assertEqual(ref.read_records(self.out.read_bytes()), [body])

    def test_crc_consistent_illegal_attributes_not_delivered(self):
        base, flipped, positions = find_attr_pair()
        with self.assertRaises(CodecError) as error:
            validate_body(flipped)
        self.assertEqual(error.exception.category, 'attribute_order')
        capture, manifest, flags = make_case([base], [positions], stored_line=ref.wire([flipped]))
        result = self.resolve(capture, manifest)
        self.assertEqual(result['delivered_frames'], 1)
        self.assertEqual(result['undelivered'], [])
        self.assertLessEqual(result['acceptances'][0], 8)
        self.assertEqual(ref.read_records(self.out.read_bytes()), [base])

    def test_ambiguous_frame_does_not_block_later_frames(self):
        base, flipped, positions = find_legal_pair()
        good = ref.body(b'later')
        capture, manifest, flags = make_case([base, good], [positions, []],
                                             stored_line=ref.wire([flipped, good]))
        result = self.resolve(capture, manifest)
        self.assertEqual(result['frames'], 2)
        self.assertEqual(result['delivered_frames'], 1)
        entry, = result['undelivered']
        self.assertEqual(entry['frame'], 0)
        self.assertEqual(entry['flag'], flags[0])
        self.assertIn(entry['reason'], ('multiple_solutions', 'undecided'))
        self.assertLessEqual(entry['acceptances'], 8)
        self.assertEqual(ref.read_records(self.out.read_bytes()), [good])

    def test_four_bit_frame_budget_undecided(self):
        body = ref.body(bytes(200), seq=0, address=1)
        after = ref.body(b'after')
        wire = ref.wire([body, after])
        self.assertEqual(wire[56:60], '1000')  # payload length LEB high byte 0x01, LSB first
        capture, manifest, flags = make_case([body, after], [[48, 49, 50, 51], []])
        result = self.resolve(capture, manifest)
        self.assertEqual(result['delivered_frames'], 1)
        entry, = result['undelivered']
        self.assertEqual((entry['frame'], entry['flag']), (0, flags[0]))
        self.assertEqual((entry['reason'], entry['acceptances']), ('undecided', 8))
        self.assertEqual(result['acceptances'], [8, 1])
        self.assertEqual(ref.read_records(self.out.read_bytes()), [after])

    def test_no_solution_frame_is_skipped(self):
        good = ref.body(b'good')
        capture, manifest, flags = make_case([ref.body(bytes(20)), good], [[], []])
        line = list(ref.wire([ref.body(bytes(20)), good]))
        line[8 + 40] = '1'  # corrupt a known, unmarked payload bit of the first frame
        result = self.resolve(ref.capture(''.join(line)), manifest)
        self.assertEqual(result['delivered_frames'], 1)
        entry, = result['undelivered']
        self.assertEqual((entry['frame'], entry['reason']), (0, 'no_solution'))
        self.assertEqual(ref.read_records(self.out.read_bytes()), [good])

    def test_envelope_failures(self):
        body = ref.body(b'x')
        capture, manifest, flags = make_case([body], [[]])
        cases = [('trailing', capture + b'\x00', manifest), ('truncated', capture[:-1], manifest)]
        bad = bytearray(capture)
        bad[0] = ord('X')
        cases.append(('magic', bytes(bad), manifest))
        for seq in range(40):
            padded = ref.body(b'pad', seq=seq)
            bits = len(ref.wire([padded]))
            if bits % 8:
                packed = bytearray(ref.capture(ref.wire([padded])))
                packed[-1] |= 1 << (bits % 8)
                cases.append(('padding', bytes(packed), make_case([padded], [[]])[1]))
                break
        else:
            self.fail('no unpadded capture found')
        for category, data, text in cases:
            with self.subTest(category=category):
                self.cap.write_bytes(data)
                self.man.write_text(text)
                result = self.cli('resolve', self.cap, self.man, '--output', self.out)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(json.loads(result.stderr)['category'], category)
                self.assertFalse(self.out.exists())

    def test_manifest_and_boundary_errors(self):
        bodies = [ref.body(b'a'), ref.body(b'b')]
        capture, manifest, flags = make_case(bodies, [[], []])
        f0, f1 = flags
        valid_bits = len(ref.wire(bodies))
        cases = [(f'{f0} x\n', 'manifest'), (f'{f0} 08\n', 'manifest'),
                 (f'{f0} 9 10 11 12 13\n', 'manifest'), (f'{f0} 9\n{f1}', 'manifest'),
                 (f'{f0} 9 9\n{f1}\n', 'boundary'), (f'{f0} {f0}\n{f1}\n', 'boundary'),
                 (f'{f0} {valid_bits}\n{f1}\n', 'boundary'), (f'{f0}\n{f1 + 1}\n', 'boundary'),
                 (f'{f1}\n', 'boundary'), ('', 'boundary')]
        for text, category in cases:
            with self.subTest(manifest=text, category=category):
                self.cap.write_bytes(capture)
                self.man.write_text(text)
                with self.assertRaises(CodecError) as error:
                    run('resolve', self.cap, self.out, manifest=self.man)
                self.assertEqual(error.exception.category, category)
                self.assertFalse(self.out.exists())
        self.cap.write_bytes(ref.capture(''))
        self.man.write_text('8\n')
        with self.assertRaises(CodecError) as error:
            run('resolve', self.cap, self.out, manifest=self.man)
        self.assertEqual(error.exception.category, 'boundary')
        line = list(ref.wire(bodies))
        line[f0 + 2] = '0'  # listed flag must match the capture's actual bits
        self.cap.write_bytes(ref.capture(''.join(line)))
        self.man.write_text(manifest)
        with self.assertRaises(CodecError) as error:
            run('resolve', self.cap, self.out, manifest=self.man)
        self.assertEqual(error.exception.category, 'boundary')

    def test_refuse_same_file_targets(self):
        bodies = [ref.body(b'a')]
        capture, manifest, flags = make_case(bodies, [[]])
        self.cap.write_bytes(capture)
        self.man.write_text(manifest)
        for source in (self.cap, self.man):
            os.link(source, self.out)
            with self.assertRaises(CodecError) as error:
                run('resolve', self.cap, self.out, manifest=self.man)
            self.assertEqual(error.exception.category, 'same_file')
            self.out.unlink()

    def test_cli_resolve_report(self):
        bodies = [ref.body(b'cli'), ref.body(bytes(100), seq=1)]
        capture, manifest, flags = make_case(bodies, [[0, 1, 2], []])
        self.cap.write_bytes(capture)
        self.man.write_text(manifest)
        result = self.cli('resolve', self.cap, self.man, '--output', self.out)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['frames'], 2)
        self.assertEqual(report['delivered_frames'], 2)
        self.assertEqual(report['undelivered'], [])
        self.assertEqual(report['acceptances'], [1, 1])
        self.assertEqual(report['valid_bits'], len(ref.wire(bodies)))
        self.assertEqual(report['output']['records'], 2)
        self.assertEqual(ref.read_records(self.out.read_bytes()), bodies)

    def test_republish_and_round_trip(self):
        bodies = [ref.body(bytes([i]) * 20, seq=i) for i in range(3)]
        capture, manifest, flags = make_case(bodies, [[0, 1], [], []])
        self.cap.write_bytes(capture)
        self.man.write_text(manifest)
        first = self.cli('resolve', self.cap, self.man, '--output', self.out)
        self.assertEqual(first.returncode, 0, first.stderr)
        published = self.out.read_bytes()
        self.assertEqual(ref.read_records(published), bodies)
        self.cap.write_bytes(capture + b'\x00\x00')
        failed = self.cli('resolve', self.cap, self.man, '--output', self.out)
        self.assertEqual(failed.returncode, 1, failed.stderr)
        self.assertEqual(json.loads(failed.stderr)['category'], 'trailing')
        self.assertEqual(self.out.read_bytes(), published)
        self.cap.write_bytes(capture)
        retry = self.cli('resolve', self.cap, self.man, '--output', self.out)
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(self.out.read_bytes(), published)
        encoded = self.folder / 'roundtrip.blf'
        decoded = self.folder / 'roundtrip.blr'
        result = self.cli('encode', self.out, '--output', encoded)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.cli('decode', encoded, '--output', decoded)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(ref.read_records(decoded.read_bytes()), bodies)


class WorkloadTests(unittest.TestCase):
    def test_seeded_uncertain_bits_workload(self):
        rng = random.Random(67193)
        bodies = [ref.body(rng.randbytes(4096), seq=index, address=1) for index in range(16)]
        marks = [[0, 1, 2]] * 15 + [[0, 1, 2, 3]]
        capture, manifest, flags = make_case(bodies, marks)
        self.assertEqual(len(ref.wire(bodies)), flags[-1] + 8)
        max_acceptances = 0
        for round_ in range(4):  # one warmup round, then three measured rounds
            with tempfile.TemporaryDirectory() as folder:
                cap = Path(folder) / 'capture.blf'
                man = Path(folder) / 'manifest.txt'
                out = Path(folder) / 'out.blr'
                cap.write_bytes(capture)
                man.write_text(manifest)
                result = run('resolve', cap, out, manifest=man)
                records = ref.read_records(out.read_bytes())
            self.assertEqual(result['frames'], 16)
            self.assertGreaterEqual(result['delivered_frames'], 15)
            self.assertEqual(records[:15], bodies[:15])
            if result['delivered_frames'] == 16:
                self.assertEqual(records, bodies)
                self.assertEqual(result['undelivered'], [])
            else:
                self.assertEqual(len(records), 15)
                entry, = result['undelivered']
                self.assertEqual((entry['frame'], entry['flag']), (15, flags[15]))
                self.assertEqual(entry['reason'], 'undecided')
            if round_:
                max_acceptances = max(max_acceptances, *result['acceptances'])
        self.assertLessEqual(max_acceptances, 8)


if __name__ == '__main__':
    unittest.main()
