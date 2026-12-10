"""Regression tests for the incremental BLF1 handoff sender/receiver.

Covers:
* slicing-independent delivery boundaries and bytes at fixed request points;
* the mandated seed-67193 capacity pause/resume scenario (two workers, three
  payload kinds, 16 x 4096 records, pause after record 8 + 2 length bytes);
* strict whole-file receiver semantics, locatable diagnostics and retry after
  rejection (illegal nested attributes with correct CRC; trailing bytes);
* the two-successful-delivery BLR1 recombination and original encode/decode
  round trip;
* sender failure classes and bounded/no-empty-file behaviour;
* compatibility of delivered files with the existing CLI verify/decode.
"""
import io
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'tools'))

import reference as ref
import verify_handoff as vh
from bitstuffed_link_frames import (HANDOFF_FILE_CAP, CodecError,
                                    HandoffReceiver, HandoffSender,
                                    concat_blr, decode_capture, encode_records)

CLI = [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m',
       'bitstuffed_link_frames']
GOLD = bytes.fromhex(
    '424c4631b4000000000000007e0101dff70508f86e1ae31710100000208096869de707')
GOLD_RECORDS = bytes.fromhex(
    '424c5231070000000101ffff0001ff080000000101010000026869')


def feed_chunks(receiver_or_sender, data, sizes):
    pos = 0
    for size in sizes:
        receiver_or_sender.feed(data[pos:pos + size])
        pos += size
    assert pos == len(data)


def pattern_sizes(total, plan):
    sizes = []
    pos = 0
    i = 0
    while pos < total:
        size = min(plan[i % len(plan)], total - pos)
        sizes.append(size)
        pos += size
        i += 1
    return sizes


def chunk_plan(data, kind, seed=1):
    if kind == 'bulk':
        return [len(data)]
    if kind == 'byte':
        return [1] * len(data)
    if kind == 'pattern':
        return pattern_sizes(len(data), (1, 3, 7, 13, 64, 257, 4096))
    rng = random.Random(seed)
    steps = (1, 2, 5, 13, 31, 100, 1000, 4096)
    sizes = []
    pos = 0
    while pos < len(data):
        size = min(rng.choice(steps), len(data) - pos)
        sizes.append(size)
        pos += size
    return sizes


def pause_after_records(data, after, partial=0):
    """Byte position after ``after`` records plus ``partial`` bytes of next."""
    at = 4
    for _ in range(after):
        size = int.from_bytes(data[at:at + 4], 'little')
        at += 4 + size
    return at + partial


def run_sliced(data, pause_pos, plan_kind, seed=1):
    sender = HandoffSender()
    prefix_sizes = chunk_plan(data[:pause_pos], plan_kind, seed)
    feed_chunks(sender, data[:pause_pos], prefix_sizes)
    pre = sender.deliver()
    suffix_sizes = chunk_plan(data[pause_pos:], plan_kind, seed + 11)
    feed_chunks(sender, data[pause_pos:], suffix_sizes)
    post = sender.finish()
    return pre, post


def assert_files_match_reference(testcase, files, expected_bodies):
    seen = []
    for file_bytes in files:
        testcase.assertLessEqual(len(file_bytes), HANDOFF_FILE_CAP)
        testcase.assertEqual(file_bytes[:4], b'BLF1')
        # Existing strict decode accepts every delivery.
        decode_capture(io.BytesIO(file_bytes))
        bodies = ref.interpret(file_bytes)
        # Independent reference rebuild is byte-identical.
        testcase.assertEqual(ref.capture(ref.wire(bodies)), file_bytes)
        seen.extend(bodies)
    testcase.assertEqual(seen, expected_bodies)


class SlicingDeterminismTests(unittest.TestCase):
    def test_boundaries_and_bytes_independent_of_cuts(self):
        nested = ref.body(attrs=b'\x01\x02\x00\x02\x03\x01\x01\x00\x01\x03\x00',
                          address=16383)
        inputs = [
            GOLD_RECORDS,
            ref.records([ref.body(b'a' * 10, seq=i, address=i + 1) for i in range(6)]),
            ref.records([ref.body(payload=bytes([i]) * 500, seq=i) for i in range(4)]
                        + [nested, ref.body(b'\xff' * 300)]),
        ]
        for data in inputs:
            bodies = ref.read_records(data)
            for after, partial in ((0, 0), (1, 2), (len(bodies) - 1, 3)):
                pause = pause_after_records(data, after, partial)
                with self.subTest(bytes=len(data), after=after, partial=partial):
                    canonical_pre, canonical_post = run_sliced(data, pause, 'bulk')
                    for kind, seed in (('byte', 0), ('pattern', 0), ('random', 1),
                                       ('random', 2), ('random', 3)):
                        pre, post = run_sliced(data, pause, kind, seed)
                        self.assertEqual(pre, canonical_pre, (kind, 'pre boundaries/bytes'))
                        self.assertEqual(post, canonical_post, (kind, 'post boundaries/bytes'))
                    # The canonical packaging is valid and ordered.
                    assert_files_match_reference(
                        self, canonical_pre, bodies[:after])
                    assert_files_match_reference(
                        self, canonical_post, bodies[after:])

    def test_repeated_deliver_without_new_records_is_empty(self):
        data = ref.records([ref.body(b'only')])
        sender = HandoffSender()
        sender.feed(data[:-1])  # record still incomplete
        self.assertEqual(sender.deliver(), [])
        sender.feed(data[-1:])
        first = sender.deliver()
        self.assertEqual(len(first), 1)
        self.assertEqual(sender.deliver(), [])
        self.assertEqual(sender.deliver(), [])
        self.assertEqual(sender.finish(), [])

    def test_empty_blr_produces_nothing(self):
        sender = HandoffSender()
        sender.feed(b'BLR1')
        self.assertEqual(sender.deliver(), [])
        self.assertEqual(sender.finish(), [])


class CapacityRegressionTests(unittest.TestCase):
    """The mandated seed-67193 two-worker / three-kind capacity scenario."""

    def test_six_worker_inputs_pause_and_resume(self):
        evidence = []
        for worker in range(2):
            for kind in range(3):
                scenario = vh.run_scenario(worker, kind, round_index=0)
                evidence.append(scenario)
                self.assertTrue(scenario['passed'])
                # Eight records per segment -> deterministic greedy gives two
                # files for every frozen payload kind under the 21,000 cap.
                self.assertEqual(scenario['pre_files'], 2, scenario)
                self.assertEqual(scenario['post_files'], 2, scenario)
                self.assertLessEqual(scenario['max_file_bytes'], HANDOFF_FILE_CAP)
                self.assertTrue(scenario['slice_invariant'])
                self.assertEqual(scenario['pause_records'], 8)
                for item in scenario['files']:
                    self.assertLessEqual(item['file_bytes'], HANDOFF_FILE_CAP)
                    self.assertEqual(item['file_bytes'],
                                     12 + (item['valid_bits'] + 7) // 8)
        max_bytes = max(s['max_file_bytes'] for s in evidence)
        max_pre = max(s['pre_files'] for s in evidence)
        max_post = max(s['post_files'] for s in evidence)
        self.assertLessEqual(max_bytes, HANDOFF_FILE_CAP)
        self.assertLessEqual(max_pre, vh.SEGMENT_FILE_LIMIT)
        self.assertLessEqual(max_post, vh.SEGMENT_FILE_LIMIT)
        # Frozen fixture digests stay tied to the baseline seed.
        for worker in range(2):
            for kind in range(3):
                data = vh.build_input(worker, kind)
                self.assertEqual(vh.sha(data),
                                 vh.vb.INPUT_DIGESTS[4 * worker + kind])


class ReceiverStrictnessTests(unittest.TestCase):
    def make_legal_batch(self, bodies):
        sender = HandoffSender()
        sender.feed(ref.records(bodies))
        files = sender.finish()
        self.assertEqual(len(files), 1)
        return files[0]

    def test_reject_nested_illegal_and_trailing_then_resend(self):
        # First successful handoff: batch A (two records, one legal nested).
        nested_ok = ref.body(
            attrs=b'\x01\x02\x00\x02\x03\x01\x01\x00\x01\x03\x00', address=16383)
        bodies_a = [ref.body(b'alpha', seq=0), nested_ok]
        blr_a = ref.records(bodies_a)
        legal_a = self.make_legal_batch(bodies_a)

        receiver = HandoffReceiver()
        feed_chunks(receiver, legal_a, chunk_plan(legal_a, 'byte'))
        delivery_a = receiver.end()
        self.assertEqual(delivery_a.blr, blr_a)
        self.assertEqual(delivery_a.records, 2)
        self.assertEqual(receiver.delivered_records, 2)
        self.assertEqual(receiver.delivered_handoffs, 1)

        # Rejection 1: a file with legal front frames and a last frame whose
        # CRC is correct but whose nested attributes are illegal.
        front = ref.body(b'front-frame')
        bad_nested = ref.body(attrs=b'\x01\x01\x00\x01\x01\x00')  # duplicate leaf number
        bad_file = ref.capture(ref.wire([front, bad_nested]))
        expected_flag_bit = (len(ref.FLAG) + len(ref.frame(front)) + len(ref.FLAG)
                             + len(ref.frame(bad_nested)))
        for attempt in range(2):  # re-feeding the rejected handoff is safe
            feed_chunks(receiver, bad_file, chunk_plan(bad_file, 'pattern'))
            with self.assertRaises(CodecError) as caught:
                receiver.end()
            error = caught.exception
            self.assertEqual(error.category, 'attribute_order')
            self.assertEqual(error.unit, 'bit')
            self.assertEqual(error.offset, expected_flag_bit)
            self.assertEqual(receiver.last_error, error.diagnostic())
            self.assertEqual(receiver.delivered_records, 2)
            self.assertEqual(receiver.delivered_handoffs, 1)
            self.assertEqual(len(receiver._file), 0)

        # Rejection 2: a legal file with an extra trailing byte.
        bodies_b = [ref.body(b'beta-one', seq=10),
                    ref.body(b'beta-two' * 12, attrs=b'\x01\x01\x05hello', seq=11)]
        blr_b = ref.records(bodies_b)
        legal_b = self.make_legal_batch(bodies_b)
        appended = legal_b + b'\x00'
        feed_chunks(receiver, appended, chunk_plan(appended, 'random', seed=7))
        with self.assertRaises(CodecError) as caught:
            receiver.end()
        error = caught.exception
        self.assertEqual(error.category, 'trailing')
        self.assertEqual(error.unit, 'byte')
        self.assertEqual(error.offset, len(legal_b))
        self.assertEqual(receiver.delivered_records, 2)

        # Re-send the clean legal handoff on the same receiver: second success.
        feed_chunks(receiver, legal_b, chunk_plan(legal_b, 'byte'))
        delivery_b = receiver.end()
        self.assertEqual(delivery_b.blr, blr_b)
        self.assertEqual(receiver.delivered_records, 4)
        self.assertEqual(receiver.delivered_handoffs, 2)

        # Combine the two successful deliveries in received order and round
        # trip through the original encode + strict decode.
        combined = concat_blr(delivery_a.blr, delivery_b.blr)
        self.assertEqual(combined, ref.records(bodies_a + bodies_b))
        packed = io.BytesIO()
        stats = encode_records(io.BytesIO(combined), packed.write)
        blf = b'BLF1' + stats['valid_bits'].to_bytes(8, 'little') + packed.getvalue()
        restored = io.BytesIO()
        result = decode_capture(io.BytesIO(blf), restored.write)
        self.assertFalse(result['lossy'])
        self.assertEqual(restored.getvalue(), combined)
        self.assertEqual(ref.read_records(restored.getvalue()), bodies_a + bodies_b)
        self.assertEqual(ref.interpret(blf), bodies_a + bodies_b)

    def test_receiver_outer_diagnostics_and_reuse(self):
        receiver = HandoffReceiver()
        # Bad magic, located at byte 0 of the file.
        with self.assertRaises(CodecError) as caught:
            receiver.feed(b'NOPE' + b'\x00' * 20)
        self.assertEqual(caught.exception.diagnostic(),
                         dict(category='magic', offset=0, unit='byte'))

        # Over-limit declaration: header promises 21,001 file bytes.
        declared_bits = (HANDOFF_FILE_CAP - 12) * 8 + 8
        huge_decl = b'BLF1' + declared_bits.to_bytes(8, 'little')
        with self.assertRaises(CodecError) as caught:
            receiver.feed(huge_decl)
        self.assertEqual(caught.exception.category, 'handoff_declaration')
        self.assertEqual((caught.exception.offset, caught.exception.unit), (4, 'byte'))

        # Actual oversized handoff crossing the slot cap.
        receiver.feed(GOLD)  # a valid small handoff staged first
        with self.assertRaises(CodecError) as caught:
            receiver.feed(b'\xff' * (HANDOFF_FILE_CAP + 1))
        self.assertEqual(caught.exception.category, 'handoff_oversize')
        self.assertEqual((caught.exception.offset, caught.exception.unit),
                         (HANDOFF_FILE_CAP, 'byte'))

        # Truncated file: declared packed bytes never arrive.
        receiver = HandoffReceiver()
        truncated = GOLD[:-5]
        receiver.feed(truncated)
        with self.assertRaises(CodecError) as caught:
            receiver.end()
        self.assertEqual(caught.exception.category, 'truncated')
        self.assertEqual(caught.exception.unit, 'byte')
        self.assertEqual(caught.exception.offset, len(truncated))

        # Non-zero tail padding bit.
        padded = GOLD[:-1] + bytes([GOLD[-1] | 0x10])
        receiver = HandoffReceiver()
        receiver.feed(padded)
        with self.assertRaises(CodecError) as caught:
            receiver.end()
        self.assertEqual(caught.exception.category, 'padding')
        self.assertEqual((caught.exception.offset, caught.exception.unit),
                         (len(GOLD) - 1, 'byte'))

        # A legal file still succeeds on a fresh receiver and on a reused one.
        receiver = HandoffReceiver()
        receiver.feed(GOLD)
        delivery = receiver.end()
        self.assertEqual(delivery.records, 2)
        receiver.feed(GOLD)  # another handoff on the same receiver session
        delivery2 = receiver.end()
        self.assertEqual(delivery2.records, 2)
        self.assertEqual(receiver.delivered_records, 4)

    def test_empty_end_is_rejected(self):
        receiver = HandoffReceiver()
        with self.assertRaises(CodecError) as caught:
            receiver.end()
        self.assertEqual(caught.exception.category, 'truncated')
        # Receiver remains usable.
        receiver.feed(GOLD)
        self.assertEqual(receiver.end().records, 2)


class SenderFailureTests(unittest.TestCase):
    def test_illegal_record_fails_but_prior_delivery_stays_usable(self):
        good = ref.body(b'good-record')
        bad = ref.body(attrs=b'\x03')  # unknown attribute tag, correct framing
        stream = ref.records([good, bad])
        good_end = 4 + 4 + len(good)
        sender = HandoffSender()
        sender.feed(stream[:good_end])
        delivered = sender.deliver()
        self.assertEqual(len(delivered), 1)
        # The earlier file is an independent valid BLF1.
        decode_capture(io.BytesIO(delivered[0]))
        self.assertEqual(ref.capture(ref.wire([good])), delivered[0])

        with self.assertRaises(CodecError) as caught:
            sender.feed(stream[good_end:])
        self.assertEqual(caught.exception.category, 'attribute_tag')
        self.assertEqual(caught.exception.unit, 'byte')
        # The bad record's length field starts at good_end; its tag is at
        # body offset 6 -> BLR1 offset good_end + 4 + 6.
        self.assertEqual(caught.exception.offset, good_end + 10)
        self.assertTrue(sender._failed)
        with self.assertRaises(RuntimeError):
            sender.deliver()
        # Completed delivery still consumable after the failure.
        self.assertEqual(ref.interpret(delivered[0]), [good])

    def test_truncated_record_at_end(self):
        data = ref.records([ref.body(b'x' * 100)])
        sender = HandoffSender()
        sender.feed(data[:-2])
        with self.assertRaises(CodecError) as caught:
            sender.finish()
        self.assertEqual(caught.exception.category, 'truncated')
        self.assertEqual(caught.exception.unit, 'byte')
        self.assertEqual(caught.exception.offset, len(data) - 2)

        sender = HandoffSender()
        sender.feed(b'BLR1\x07\x00')  # only two bytes of a length field
        with self.assertRaises(CodecError) as caught:
            sender.finish()
        self.assertEqual(caught.exception.category, 'truncated')
        self.assertEqual(caught.exception.offset, 6)

        # A stream with no magic at all is truncated at byte 0.
        sender = HandoffSender()
        with self.assertRaises(CodecError) as caught:
            sender.finish()
        self.assertEqual(caught.exception.category, 'truncated')
        self.assertEqual(caught.exception.offset, 0)

    def test_legal_record_too_large_alone_for_slot(self):
        # A maximal-v1 legal record (18442-byte body) with all-0xff payload
        # and 2048 bytes of ff-rich legal attributes encodes to a 22144-byte
        # BLF via the independent oracle: it cannot fit the 21000 slot alone.
        attrs = (b'\x01\x01' + ref.leb(1024) + b'\xff' * 1024 +
                 b'\x01\x02' + ref.leb(1016) + b'\xff' * 1016)
        huge_body = ref.body(payload=b'\xff' * 16384, attrs=attrs,
                             seq=0, address=16383)
        huge_blr = ref.records([huge_body])
        self.assertGreater(len(ref.capture(ref.wire([huge_body]))), HANDOFF_FILE_CAP)
        sender = HandoffSender()
        sender.feed(huge_blr)
        with self.assertRaises(CodecError) as caught:
            sender.finish()
        self.assertEqual(caught.exception.category, 'handoff_record_limit')
        self.assertEqual(caught.exception.unit, 'byte')
        self.assertEqual(caught.exception.offset, 4)  # its length field start

        # A tightened slot also rejects an ordinary ff-heavy record alone.
        ff_record = ref.records([ref.body(payload=b'\xff' * 4096)])
        small_sender = HandoffSender(max_file_bytes=4000)
        small_sender.feed(ff_record)
        with self.assertRaises(CodecError) as caught:
            small_sender.deliver()
        self.assertEqual(caught.exception.category, 'handoff_record_limit')

    def test_invalid_cap_rejected(self):
        with self.assertRaises(ValueError):
            HandoffSender(max_file_bytes=11)
        with self.assertRaises(ValueError):
            HandoffReceiver(max_file_bytes=11)


class CliCompatibilityTests(unittest.TestCase):
    def test_delivered_file_works_with_existing_verify_and_decode(self):
        bodies = [ref.body(b'cli-one'), ref.body(b'cli-two' * 8)]
        sender = HandoffSender()
        sender.feed(ref.records(bodies))
        files = sender.finish()
        self.assertEqual(len(files), 1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'handoff.blf'
            path.write_bytes(files[0])
            verify = subprocess.run(CLI + ['verify', str(path)], cwd=ROOT,
                                     capture_output=True, timeout=10)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            import json
            report = json.loads(verify.stdout)
            self.assertEqual(report['output']['records'], 2)
            out = Path(tmp) / 'out.blr'
            decoded = subprocess.run(CLI + ['decode', str(path), '--output', str(out)],
                                     cwd=ROOT, capture_output=True, timeout=10)
            self.assertEqual(decoded.returncode, 0, decoded.stderr)
            self.assertEqual(out.read_bytes(), ref.records(bodies))


if __name__ == '__main__':
    unittest.main()
