"""Bounded BLF1 frame-body validation and incremental line decoding."""
from collections import Counter, deque
from dataclasses import dataclass, fields
from math import isfinite
from threading import Lock
from time import monotonic


class CodecError(ValueError):
    def __init__(self, category, offset, unit='bit'):
        self.category = category
        self.offset = offset
        self.unit = unit
        super().__init__(category, offset, unit)

    def diagnostic(self):
        return dict(category=self.category, offset=self.offset, unit=self.unit)


@dataclass(frozen=True)
class Limits:
    payload: int = 16384
    attributes: int = 2048
    leaf: int = 1024
    nodes: int = 128
    depth: int = 4
    expanded_frame: int = 19 * 1024
    candidate: int = 192 * 1024
    frames: int = 4096
    expanded_total: int = 16 * 1024**2
    line_bits: int = 160 * 1024**2
    scan_bits: int = 4 * 1024**2
    records_bytes: int = 17 * 1024**2
    capture_bytes: int = 21 * 1024**2
    queue: int = 8
    feed_bits: int = 65536
    closures: int = 8
    seconds: float = 60

    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if field.name == 'seconds':
                valid = type(value) in (float, int) and 0 < value <= field.default and isfinite(value)
            else:
                minimum = 1 if field.name in ('queue', 'feed_bits', 'closures') else 0
                valid = type(value) is int and minimum <= value <= field.default
            if not valid:
                raise ValueError(f'invalid limit: {field.name}')


def check_deadline(deadline, offset, unit='bit'):
    if monotonic() >= deadline:
        raise CodecError('deadline', offset, unit)


def validate_body(body, limits=Limits()):
    """Validate one body, raising with a byte offset relative to that body."""
    def fail(category, position):
        raise CodecError(category, position, 'byte')

    def leb(position, end, maximum, minimum=0):
        value = 0
        for shift in (0, 7, 14):
            if position >= end:
                fail('body_length', position)
            byte = body[position]
            value |= (byte & 127) << shift
            position += 1
            if not byte & 128:
                if shift and not byte:
                    fail('noncanonical_length', position - 1)
                if not minimum <= value <= maximum:
                    fail('field_limit', position - 1)
                return value, position
        fail('field_limit', position - 1)

    end = len(body)
    if end + 2 > limits.expanded_frame:
        fail('frame_limit', 0)
    if end < 6:
        fail('body_length', end)
    if body[0] != 1:
        fail('version', 0)
    _, position = leb(1, end, 16383, 1)
    attrs, position = leb(position + 2, end, limits.attributes)
    payload, position = leb(position, end, limits.payload)
    if position + attrs + payload != end:
        fail('body_length', position)
    stack = [(position + attrs, 0)]
    nodes = 0
    while stack:
        end, previous = stack[-1]
        if position == end:
            stack.pop()
            continue
        if nodes >= limits.nodes:
            fail('node_limit', position)
        nodes += 1
        tag = body[position]
        position += 1
        if tag == 1:
            if position >= end:
                fail('body_length', position)
            number = body[position]
            if number <= previous:
                fail('attribute_order', position)
            stack[-1] = (end, number)
            size, position = leb(position + 1, end, limits.leaf)
            if size > end - position:
                fail('body_length', position)
            position += size
        elif tag == 2:
            if len(stack) > limits.depth:
                fail('depth_limit', position - 1)
            size, position = leb(position, end, limits.attributes, 1)
            if size > end - position:
                fail('body_length', position)
            stack.append((position + size, 0))
        else:
            fail('attribute_tag', position - 1)


def _crc_byte(crc, byte):
    return CRC_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)


def _build_crc_table():
    table = []
    for index in range(256):
        crc = index
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408
            else:
                crc >>= 1
        table.append(crc)
    return tuple(table)


CRC_TABLE = _build_crc_table()


def crc16(data):
    crc = 0xffff
    for byte in data:
        crc = _crc_byte(crc, byte)
    return crc ^ 0xffff


FLAG = (0, 1, 1, 1, 1, 1, 1, 0)


def _flag_transitions():
    rows = []
    for size in range(8):
        choices = []
        for bit in (0, 1):
            candidate = FLAG[:size] + (bit,)
            if candidate == FLAG:
                choices.append((0, (), True))
                continue
            keep = min(7, len(candidate))
            while keep and candidate[-keep:] != FLAG[:keep]:
                keep -= 1
            choices.append((keep, candidate[:len(candidate) - keep], False))
        rows.append(tuple(choices))
    return tuple(rows)


_TRANSITIONS = _flag_transitions()


def _build_byte_table():
    """For each DFA prefix state and input byte (LSB first), resolve eight raw
    bits into (new_prefix, released_bits_packed, released_count, flag_count,
    flag_bit_index). Released bits are packed LSB-first in emission order. A
    single byte can complete at most one eight-bit flag."""
    rows = []
    for prefix in range(8):
        entries = []
        for value in range(256):
            state = prefix
            released = 0
            count = 0
            flags = 0
            flag_at = -1
            for shift in range(8):
                bit = (value >> shift) & 1
                state, out, is_flag = _TRANSITIONS[state][bit]
                if is_flag:
                    flags += 1
                    flag_at = shift
                else:
                    for released_bit in out:
                        released |= released_bit << count
                        count += 1
            entries.append((state, released, count, flags, flag_at))
        rows.append(tuple(entries))
    return tuple(rows)


_BYTE_TABLE = _build_byte_table()


@dataclass(frozen=True)
class Progress:
    consumed: int
    reason: str


class Decoder:
    """One non-reentrant incremental decoder. Drain remains available after failure."""
    def __init__(self, *, recover=False, limits=Limits(), deadline=None):
        self.limits = limits
        self.recover = recover
        self._gate = Lock()
        self.reset(deadline=deadline)

    def _enter(self):
        if not self._gate.acquire(blocking=False):
            raise RuntimeError('decoder operation already active')

    def reset(self, *, deadline=None):
        self._enter()
        try:
            own_deadline = monotonic() + self.limits.seconds
            self.deadline = own_deadline if deadline is None else min(own_deadline, deadline)
            self.state = 'active'
            self.mode = 'search'
            self.offset = self.prefix = self.scan = self.expanded = self.frames = 0
            self.idles = self.run = 0
            self.noise = None
            self.errors = Counter()
            self.first_error = None
            self.queue = deque()
            self._clear_candidate()
        finally:
            self._gate.release()

    def _clear_candidate(self):
        self.raw = self.ones = self.partial = self.width = self.leading = 0
        self.crc = 0xffff
        self.body = bytearray()

    def _error(self, category, offset):
        error = CodecError(category, offset)
        self.errors[category] += 1
        if self.first_error is None:
            self.first_error = error.diagnostic()
        if not self.recover:
            raise error

    def _drop(self, category, offset):
        self._error(category, offset)
        self._clear_candidate()
        self.mode = 'discard'

    def _scan(self, position):
        if self.scan >= self.limits.scan_bits:
            raise CodecError('scan_budget', position)
        self.scan += 1

    def _candidate(self, bit, position):
        if self.raw >= self.limits.candidate:
            self._scan(position)
            self._drop('candidate_limit', position)
            return
        self.raw += 1
        if self.ones == 5:
            if bit:
                # Wait for a seventh one to distinguish abort from bad stuffing.
                self.ones = 6
            else:
                self.ones = 0
            return
        if self.ones == 6:
            self._drop('abort' if bit else 'stuffing', position)
            return
        if self.width == 0:
            if self.expanded >= self.limits.expanded_total:
                raise CodecError('expanded_budget', position)
            if len(self.body) >= self.limits.expanded_frame:
                self._scan(position)
                self._drop('frame_limit', position)
                return
        self.ones = self.ones + 1 if bit else 0
        self.partial |= bit << self.width
        self.width += 1
        if self.width == 8:
            self.body.append(self.partial)
            self.expanded += 1
            self.crc = _crc_byte(self.crc, self.partial)
            self.partial = self.width = 0

    def _leading_end(self, position):
        count = self.leading
        self.leading = 0
        if count >= 7:
            self._drop('abort', position - count + 6)
            for offset in range(position - count + 7, position):
                self._scan(offset)
        else:
            for offset in range(position - count, position):
                if self.mode == 'discard':
                    self._scan(offset)
                else:
                    self._candidate(1, offset)

    def _released(self, bit, position):
        prior_run = self.run
        self.run = min(self.run + 1, 15) if bit else 0
        if self.mode == 'frame':
            if self.raw == 0 and bit:
                self.leading += 1
                if self.leading == 15:
                    for offset in range(position - 14, position + 1):
                        self._scan(offset)
                    self.idles += 1
                    self.leading = 0
                    self.mode = 'search'
                return
            if self.leading:
                self._leading_end(position)
            if self.mode == 'frame':
                self._candidate(bit, position)
                return
        self._scan(position)
        if bit and self.run == 15 and prior_run == 14:
            self.idles += 1
            if self.mode == 'search' and self.noise is not None:
                self._error('noise', self.noise)
                self.noise = None
        if self.mode == 'search' and not bit:
            if self.noise is None:
                self.noise = position - prior_run if prior_run < 15 else position

    def _flag(self, position):
        closed = False
        if self.mode == 'search':
            if self.noise is None and 0 < self.run < 15:
                self.noise = position - self.run
            if self.noise is not None:
                self._error('noise', self.noise)
        elif self.mode == 'frame':
            closed = bool(self.raw or self.leading)
            if self.leading:
                self._leading_end(position)
            if self.mode == 'frame' and self.raw:
                self._close(position)
        self.run = 0
        self.noise = None
        self._clear_candidate()
        self.mode = 'frame'
        return closed

    def _close(self, position):
        if self.ones >= 5:
            self._error('stuffing', position)
            return
        if self.width or len(self.body) < 2:
            self._error('alignment' if self.width else 'body_length', position)
            return
        body = memoryview(self.body)[:-2]
        try:
            validate_body(body, self.limits)
        except CodecError as error:
            self._error(error.category, position)
            return
        if self.crc != 0xf0b8:
            self._error('crc', position)
            return
        if self.frames >= self.limits.frames:
            raise CodecError('frame_budget', position)
        self.queue.append(bytes(body))
        self.frames += 1

    def feed(self, data, bit_offset, bit_count):
        self._enter()
        try:
            if self.state != 'active':
                raise RuntimeError('reset required')
            buffer = memoryview(data).cast('B')
            if (type(bit_offset) is not int or type(bit_count) is not int or
                    min(bit_offset, bit_count) < 0 or bit_offset + bit_count > 8 * len(buffer)):
                raise CodecError('input_slice', self.offset)
            check_deadline(self.deadline, self.offset)
            count = min(bit_count, self.limits.feed_bits)
            closed = 0
            consumed = 0
            while consumed < count:
                if len(self.queue) == self.limits.queue:
                    return Progress(consumed, 'queue')
                position = self.offset
                if position >= self.limits.line_bits:
                    raise CodecError('line_budget', position)
                source = bit_offset + consumed
                if (consumed + 8 <= count and source + 8 <= 8 * len(buffer) and
                        self.mode == 'frame' and not self.leading and self.raw):
                    byte = buffer[source >> 3] >> (source & 7)
                    if source & 7:
                        byte |= buffer[(source >> 3) + 1] << (8 - (source & 7))
                    if self._fast_byte(byte & 0xFF, position):
                        consumed += 8
                        self.offset += 8
                        if consumed % 1024 == 0:
                            check_deadline(self.deadline, self.offset)
                        continue
                if consumed % 1024 == 0:
                    check_deadline(self.deadline, position)
                bit = (buffer[source >> 3] >> (source & 7)) & 1
                old = self.prefix
                self.prefix, released, flag = _TRANSITIONS[old][bit]
                self.offset += 1
                if flag:
                    closed += self._flag(position - 7)
                    if closed == self.limits.closures:
                        return Progress(consumed + 1, 'closures')
                elif released:
                    start = position - old
                    for index, value in enumerate(released, start):
                        self._released(value, index)
                consumed += 1
            return Progress(count, 'input' if count == bit_count else 'work')
        except Exception:
            if self.state == 'active':
                self.state = 'failed'
                self._clear_candidate()
            raise
        finally:
            self._gate.release()

    def _fast_byte(self, byte, position):
        """Process eight raw bits in the clean steady state. Return False to
        fall back to the exact single-bit path for any boundary or event byte."""
        state, released, nrel, nflags, _flag_at = _BYTE_TABLE[self.prefix][byte]
        if nflags:
            return False
        if nrel == 0:
            self.prefix = state
            return True
        # Budget edges must be raised at the exact per-bit position. A byte can
        # add up to eight raw line bits, at most nrel candidate raw bits (which
        # include stuffing zeros) and at most a byte of expansion. Any byte whose
        # start is within one byte of headroom for a limit, or any session that
        # has already entered discard scanning, is handed to the exact per-bit
        # path so error offsets, scanned_bits and idle runs stay bit-identical.
        limits = self.limits
        if self.scan or self.offset + 8 > limits.line_bits or self.ones == 6:
            return False
        if self.raw + nrel >= limits.candidate:
            return False
        if limits.expanded_total - self.expanded <= 8:
            return False
        if limits.expanded_frame - len(self.body) <= 8:
            return False
        # Single pass over the released bits. raw advances for every released
        # bit (stuffing zeros included, matching _candidate's raw-first rule),
        # while the shift register/CRC skips a zero that follows five ones. A
        # sixth bare one is an abort that only the generic path may place.
        ones = self.ones
        body = self.body
        partial = self.partial
        width = self.width
        crc = self.crc
        expanded = self.expanded
        run = self.run
        kept = ones
        probe = released
        for _ in range(nrel):
            bit = probe & 1
            probe >>= 1
            run = min(run + 1, 15) if bit else 0
            if kept == 5:
                if bit:
                    return False
                kept = 0
                continue
            kept = kept + 1 if bit else 0
            partial |= bit << width
            width += 1
            if width == 8:
                body.append(partial)
                expanded += 1
                crc = _crc_byte(crc, partial)
                partial = width = 0
        self.prefix = state
        self.ones = kept
        self.run = run
        self.partial = partial
        self.width = width
        self.crc = crc
        self.raw += nrel
        self.expanded = expanded
        return True

    def drain(self):
        self._enter()
        try:
            result = tuple(self.queue)
            self.queue.clear()
            return result
        finally:
            self._gate.release()

    def finish(self):
        self._enter()
        try:
            if self.state != 'active':
                raise RuntimeError('reset required')
            check_deadline(self.deadline, self.offset)
            for position, bit in enumerate(FLAG[:self.prefix], self.offset - self.prefix):
                self._released(bit, position)
            self.prefix = 0
            if self.mode == 'frame' and self.leading:
                self._leading_end(self.offset)
            if ((self.mode == 'frame' and self.raw) or
                    (self.mode == 'search' and (self.noise is not None or 0 < self.run < 15))):
                self._error('truncated', self.offset)
            self.state = 'finished'
        except Exception:
            if self.state == 'active':
                self.state = 'failed'
                self._clear_candidate()
            raise
        finally:
            self._gate.release()

    def diagnostics(self):
        self._enter()
        try:
            return dict(lossy=bool(self.errors), recovered_frames=self.frames,
                        errors=dict(self.errors), first_error=self.first_error,
                        idle_runs=self.idles, valid_bits=self.offset, scanned_bits=self.scan)
        finally:
            self._gate.release()
