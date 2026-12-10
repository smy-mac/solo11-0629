"""Resolve BLF1 captures with declared frame boundaries and uncertain line bits."""
from struct import unpack
from time import monotonic

from .core import CodecError, Limits, _TRANSITIONS, _crc_byte, check_deadline, validate_body
from .streams import BLOCK, Reader, RecordSummary

FLAG = (0, 1, 1, 1, 1, 1, 1, 0)
ACCEPTANCES = 8
MANIFEST_CAP = 1024 * 1024
MIN_FRAME_BITS = 64

_VERSION, _ADDRESS, _SEQUENCE, _ATTRS_LEN, _PAYLOAD_LEN, _BODY, _CRC, _DONE = range(8)


class _Violation(Exception):
    """A candidate prefix can never extend to a valid v1 single frame."""


class _Budget(Exception):
    """The per-frame candidate acceptance budget is exhausted."""


def _enter_crc(state):
    state.phase = _CRC
    state.crc_left = 2
    state.expected = state.crc ^ 0xffff


class _State:
    """Incremental line and header state for one candidate path of one frame."""
    __slots__ = ('ones', 'width', 'partial', 'crc', 'expanded', 'phase',
                 'leb_value', 'leb_shift', 'seq_left', 'body_left', 'crc_left',
                 'expected', 'body')

    def __init__(self):
        self.ones = self.width = self.partial = 0
        self.crc = 0xffff
        self.expanded = 0
        self.phase = _VERSION
        self.leb_value = self.leb_shift = 0
        self.seq_left = self.body_left = self.crc_left = self.expected = 0
        self.body = bytearray()

    def snapshot(self):
        return (self.ones, self.width, self.partial, self.crc, self.expanded,
                self.phase, self.leb_value, self.leb_shift, self.seq_left,
                self.body_left, self.crc_left, self.expected, len(self.body))

    def restore(self, snap):
        (self.ones, self.width, self.partial, self.crc, self.expanded,
         self.phase, self.leb_value, self.leb_shift, self.seq_left,
         self.body_left, self.crc_left, self.expected, body_len) = snap
        del self.body[body_len:]

    def header_byte(self, byte, limits):
        """Prefix-feasible v1 header checks; violations prune the whole subtree."""
        phase = self.phase
        if phase == _VERSION:
            if byte != 1:
                raise _Violation
            self.phase = _ADDRESS
        elif phase == _SEQUENCE:
            self.seq_left -= 1
            if not self.seq_left:
                self.phase = _ATTRS_LEN
                self.leb_value = self.leb_shift = 0
        elif phase in (_ADDRESS, _ATTRS_LEN, _PAYLOAD_LEN):
            self.leb_value |= (byte & 127) << self.leb_shift
            if byte & 128:
                self.leb_shift += 7
                if self.leb_shift > 14:
                    raise _Violation
                return
            if self.leb_shift and not byte:
                raise _Violation
            value = self.leb_value
            self.leb_value = self.leb_shift = 0
            if phase == _ADDRESS:
                if not 1 <= value <= 16383:
                    raise _Violation
                self.phase = _SEQUENCE
                self.seq_left = 2
            elif phase == _ATTRS_LEN:
                if value > limits.attributes:
                    raise _Violation
                self.body_left = value
                self.phase = _PAYLOAD_LEN
            else:
                if value > limits.payload:
                    raise _Violation
                self.body_left += value
                if self.body_left:
                    self.phase = _BODY
                else:
                    _enter_crc(self)
        elif phase == _BODY:
            self.body_left -= 1
            if not self.body_left:
                _enter_crc(self)
        elif phase == _CRC:
            if byte != (self.expected & 0xff):
                raise _Violation
            self.expected >>= 8
            self.crc_left -= 1
            if not self.crc_left:
                self.phase = _DONE
        else:
            raise _Violation


class _Work:
    """Global work counters shared by every candidate scan of one operation."""

    def __init__(self, limits, deadline):
        self.limits = limits
        self.deadline = deadline
        self.expanded = 0

    def apply(self, state, bit, position):
        if state.ones == 5:
            if bit:
                raise _Violation
            state.ones = 0
            return
        state.ones = state.ones + 1 if bit else 0
        state.partial |= bit << state.width
        state.width += 1
        if state.width == 8:
            if state.expanded >= self.limits.expanded_frame:
                raise _Violation
            if self.expanded >= self.limits.expanded_total:
                raise CodecError('expanded_budget', position)
            byte = state.partial
            state.partial = state.width = 0
            state.body.append(byte)
            state.expanded += 1
            self.expanded += 1
            state.crc = _crc_byte(state.crc, byte)
            state.header_byte(byte, self.limits)


def _resolve(buf, base, start, end, uncertain, limits, work):
    """Resolve one declared frame. Return (outcome, body, acceptances)."""
    if not MIN_FRAME_BITS <= end - start <= limits.candidate:
        return 'no_solution', None, 0
    state = _State()
    found = []
    acceptances = 0
    last = len(uncertain)

    def scan(p, q):
        while p < q:
            if p & 1023 == 0:
                check_deadline(work.deadline, p)
            work.apply(state, (buf[(p - base) >> 3] >> (p & 7)) & 1, p)
            p += 1

    def leaf():
        nonlocal acceptances
        if acceptances >= ACCEPTANCES:
            raise _Budget
        acceptances += 1
        if state.ones >= 5 or state.width or state.expanded < 2:
            return
        body = bytes(state.body[:-2])
        try:
            validate_body(body, limits)
        except CodecError:
            return
        if state.crc != 0xf0b8:
            return
        found.append(body)

    def dfs(index, position):
        if len(found) >= 2:
            return
        snap = state.snapshot()
        try:
            if index == last:
                scan(position, end)
                leaf()
            else:
                u = uncertain[index]
                scan(position, u)
                for value in (0, 1):
                    branch = state.snapshot()
                    try:
                        work.apply(state, value, u)
                        dfs(index + 1, u + 1)
                    except _Violation:
                        pass
                    state.restore(branch)
                    if len(found) >= 2:
                        return
        except _Violation:
            pass
        state.restore(snap)

    incomplete = False
    try:
        dfs(0, start)
    except _Budget:
        incomplete = True
    if len(found) >= 2:
        return 'multiple_solutions', None, acceptances
    if incomplete:
        return 'undecided', None, acceptances
    if found:
        return 'delivered', found[0], acceptances
    return 'no_solution', None, acceptances


class _Window:
    """Rolling view over the packed bit stream, retaining bits from `base` on."""

    def __init__(self, reader, total):
        self.reader = reader
        self.total = total
        self.buf = bytearray()
        self.base = 0

    def fill(self, upto):
        have = self.base + 8 * len(self.buf)
        if upto <= have:
            return
        need = (upto - have + 7) // 8
        while need:
            block = self.reader.exact(min(BLOCK, need))
            self.buf += block
            need -= len(block)

    def bit(self, position):
        self.fill(position + 1)
        return (self.buf[(position - self.base) >> 3] >> (position & 7)) & 1

    def release(self, upto):
        drop = min((upto - self.base) >> 3, len(self.buf))
        if drop > 0:
            del self.buf[:drop]
            self.base += 8 * drop


def _expect_flag(bit_at, position):
    for index, want in enumerate(FLAG):
        if bit_at(position + index) != want:
            raise CodecError('boundary', position)


def _stray_check(bit_at, start, end, uncertain, deadline, release=None):
    """A complete flag pattern in known content bits means an omitted boundary."""
    prefix = 0
    marks = iter(uncertain)
    skip = next(marks, None)
    for p in range(start, end):
        if p & 1023 == 0:
            check_deadline(deadline, p)
            if release is not None:
                release(p - 16)
        if skip is not None and p == skip:
            prefix = 0
            skip = next(marks, None)
            continue
        prefix, _, flag = _TRANSITIONS[prefix][bit_at(p)]
        if flag:
            raise CodecError('boundary', p - 7)


def _parse_manifest(data, valid_bits, limits):
    """Parse the manifest text into (flag position, uncertain positions) per frame."""
    if not data:
        if valid_bits:
            raise CodecError('boundary', 0)
        return []
    if valid_bits < 8:
        raise CodecError('boundary', 0)
    if not data.endswith(b'\n'):
        raise CodecError('manifest', len(data) - 1, 'byte')
    frames = []
    prev_end = 8
    offset = 0
    for line in data[:-1].split(b'\n'):
        tokens = line.split(b' ')
        if len(tokens) > 5:
            raise CodecError('manifest', offset, 'byte')
        values = []
        pos = offset
        for token in tokens:
            if not token or not token.isdigit() or (len(token) > 1 and token[0] == 48):
                raise CodecError('manifest', pos, 'byte')
            try:
                values.append(int(token))
            except ValueError:
                raise CodecError('manifest', pos, 'byte')
            pos += len(token) + 1
        flag = values[0]
        if flag < prev_end:
            raise CodecError('boundary', flag)
        at = prev_end
        for u in values[1:]:
            if u < at or u >= flag:
                raise CodecError('boundary', u)
            at = u + 1
        frames.append((flag, values[1:]))
        if len(frames) > limits.frames:
            raise CodecError('frame_budget', flag)
        prev_end = flag + 8
        offset += len(line) + 1
    if prev_end != valid_bits:
        raise CodecError('boundary', min(prev_end, valid_bits))
    return frames


def resolve_capture(capture, manifest, sink=None, *, limits=Limits(), deadline=None):
    """Resolve a BLF1 capture using a boundary/uncertainty manifest. Return a report."""
    local = monotonic() + limits.seconds
    deadline = local if deadline is None else min(local, deadline)
    if limits.capture_bytes < 12:
        raise CodecError('capture_budget', 0, 'byte')
    reader = Reader(capture, deadline)
    reader.magic(b'BLF1')
    bits, = unpack('<Q', reader.exact(8))
    if bits > limits.line_bits:
        raise CodecError('line_budget', 4, 'byte')
    if (bits + 7) // 8 > limits.capture_bytes - 12:
        raise CodecError('capture_budget', 4, 'byte')
    listing = Reader(manifest, deadline)
    data = bytearray()
    while len(data) <= MANIFEST_CAP:
        block = listing.read(min(BLOCK, MANIFEST_CAP + 1 - len(data)))
        if not block:
            break
        data += block
    else:
        raise CodecError('manifest', MANIFEST_CAP, 'byte')
    frames = _parse_manifest(bytes(data), bits, limits)
    summary = RecordSummary(limits.records_bytes, deadline, sink)
    work = _Work(limits, deadline)
    window = _Window(reader, bits)
    acceptances = []
    undelivered = []
    delivered = 0
    if frames:
        _expect_flag(window.bit, 0)
    previous = 8
    for index, (flag, uncertain) in enumerate(frames):
        start = previous
        window.release(start)
        if flag - start > limits.candidate:
            _stray_check(window.bit, start, flag, uncertain, deadline, release=window.release)
            outcome, body, count = 'no_solution', None, 0
        else:
            window.fill(flag + 8)
            buf, base = window.buf, window.base

            def bit_at(p, buf=buf, base=base):
                return (buf[(p - base) >> 3] >> (p & 7)) & 1

            _stray_check(bit_at, start, flag, uncertain, deadline)
            outcome, body, count = _resolve(buf, base, start, flag, uncertain, limits, work)
        acceptances.append(count)
        if body is None:
            undelivered.append(dict(frame=index, flag=flag, reason=outcome, acceptances=count))
        else:
            summary.record(body)
            delivered += 1
        _expect_flag(window.bit, flag)
        previous = flag + 8
    if bits % 8 and window.buf[((bits - 1) - window.base) // 8] >> (bits % 8):
        raise CodecError('padding', reader.offset - 1, 'byte')
    if reader.read(1):
        raise CodecError('trailing', reader.offset - 1, 'byte')
    check_deadline(deadline, bits)
    return dict(valid_bits=bits, frames=len(frames), delivered_frames=delivered,
                acceptances=acceptances, undelivered=undelivered, output=summary.result())
