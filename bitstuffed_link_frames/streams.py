"""Stream adapters for BLR1 records and BLF1 captures."""
from hashlib import sha256
from struct import pack, unpack
from time import monotonic

from .core import CodecError, Decoder, FLAG, Limits, check_deadline, crc16, validate_body

BLOCK = 8192


class Reader:
    def __init__(self, source, deadline):
        self.source = source
        self.deadline = deadline
        self.offset = 0

    def read(self, size):
        check_deadline(self.deadline, self.offset, 'byte')
        try:
            data = self.source.read(size)
        except CodecError as error:
            if error.offset is None:
                raise CodecError(error.category, self.offset, 'byte') from error
            raise
        except OSError as error:
            raise CodecError('io', self.offset, 'byte') from error
        check_deadline(self.deadline, self.offset, 'byte')
        if not isinstance(data, bytes) or len(data) > size:
            raise CodecError('io', self.offset, 'byte')
        self.offset += len(data)
        return data

    def exact(self, size, *, eof=False):
        data = bytearray()
        while len(data) < size:
            chunk = self.read(min(BLOCK, size - len(data)))
            if not chunk:
                if eof and not data:
                    return b''
                raise CodecError('truncated', self.offset, 'byte')
            data.extend(chunk)
        return bytes(data)

    def magic(self, expected):
        magic = self.exact(4)
        if magic != expected:
            position = next(i for i in range(4) if magic[i] != expected[i])
            raise CodecError('magic', position, 'byte')


def write_exact(sink, data, deadline, offset):
    check_deadline(deadline, offset, 'byte')
    try:
        size = sink(data)
    except OSError as error:
        raise CodecError('io', offset, 'byte') from error
    if size is not None and size != len(data):
        raise CodecError('io', offset, 'byte')
    check_deadline(deadline, offset + len(data), 'byte')


class RecordSummary:
    def __init__(self, limit, deadline, sink=None):
        self.limit, self.deadline, self.sink = limit, deadline, sink
        self.digest = sha256()
        self.size = self.count = 0
        self._write(b'BLR1')

    def _write(self, data):
        if len(data) > self.limit - self.size:
            raise CodecError('records_budget', self.size, 'byte')
        if self.sink is not None:
            write_exact(self.sink, data, self.deadline, self.size)
        self.digest.update(data)
        self.size += len(data)

    def record(self, body):
        if len(body) + 4 > self.limit - self.size:
            raise CodecError('records_budget', self.size, 'byte')
        self._write(pack('<I', len(body)))
        self._write(body)
        self.count += 1

    def result(self):
        return dict(records=self.count, bytes=self.size, sha256=self.digest.hexdigest())


class BitWriter:
    def __init__(self, sink, limits, deadline):
        self.sink, self.limits, self.deadline = sink, limits, deadline
        self.bits = self.partial = self.width = self.bytes = 0
        self.block = bytearray()

    def flush(self):
        if self.block:
            write_exact(self.sink, bytes(self.block), self.deadline, 12 + self.bytes)
            self.bytes += len(self.block)
            self.block.clear()

    def bit(self, bit):
        if self.bits >= self.limits.line_bits:
            raise CodecError('line_budget', self.bits)
        if self.width == 0 and self.bits // 8 >= self.limits.capture_bytes - 12:
            raise CodecError('capture_budget', 12 + self.bits // 8, 'byte')
        self.partial |= bit << self.width
        self.bits += 1
        self.width += 1
        if self.width == 8:
            self.block.append(self.partial)
            self.partial = self.width = 0
            if len(self.block) == BLOCK:
                self.flush()

    def flag(self):
        for bit in FLAG:
            self.bit(bit)

    def frame(self, body):
        start = self.bits
        ones = stuffed = 0
        wire = body + pack('<H', crc16(body))
        for index, byte in enumerate(wire):
            if index % 128 == 0:
                check_deadline(self.deadline, self.bits)
            for shift in range(8):
                bit = (byte >> shift) & 1
                if self.bits - start >= self.limits.candidate:
                    raise CodecError('candidate_limit', self.bits)
                self.bit(bit)
                ones = ones + 1 if bit else 0
                if ones == 5:
                    if self.bits - start >= self.limits.candidate:
                        raise CodecError('candidate_limit', self.bits)
                    self.bit(0)
                    stuffed += 1
                    ones = 0
        self.flag()
        return stuffed

    def finish(self):
        if self.width:
            self.block.append(self.partial)
        self.flush()


def _deadline(limits, deadline):
    local = monotonic() + limits.seconds
    return local if deadline is None else min(local, deadline)


def encode_records(source, sink, *, limits=Limits(), deadline=None):
    """Encode BLR1 to a synchronous packed-byte callback. Return valid bits and summaries."""
    deadline = _deadline(limits, deadline)
    if limits.capture_bytes < 12:
        raise CodecError('capture_budget', 0, 'byte')
    summary = RecordSummary(limits.records_bytes, deadline)
    reader = Reader(source, deadline)
    reader.magic(b'BLR1')
    writer = BitWriter(sink, limits, deadline)
    expanded = stuffed = 0
    while True:
        start = reader.offset
        # A one-byte EOF probe distinguishes equality at the cap from excess input.
        first = reader.exact(1, eof=True)
        if not first:
            break
        if start + 4 > limits.records_bytes:
            raise CodecError('records_budget', start, 'byte')
        size, = unpack('<I', first + reader.exact(3))
        if not size or size + 2 > limits.expanded_frame:
            raise CodecError('frame_limit', start, 'byte')
        # At most ten header bytes for the v1 field ranges.
        if size > 10 + limits.attributes + limits.payload:
            raise CodecError('body_length', start, 'byte')
        if start + 4 + size > limits.records_bytes:
            raise CodecError('records_budget', start, 'byte')
        if expanded + size + 2 > limits.expanded_total:
            raise CodecError('expanded_budget', start, 'byte')
        if summary.count >= limits.frames:
            raise CodecError('frame_budget', start, 'byte')
        body = reader.exact(size)
        try:
            validate_body(body, limits)
        except CodecError as error:
            raise CodecError(error.category, start + 4 + error.offset, 'byte') from error
        summary.record(body)
        expanded += size + 2
        if summary.count == 1:
            writer.flag()
        stuffed += writer.frame(body)
    writer.finish()
    return dict(valid_bits=writer.bits, stuffed_bits=stuffed, output=summary.result())


def decode_capture(source, sink=None, *, recover=False, limits=Limits(), deadline=None):
    """Decode BLF1 into a BLR1 sink, or compute its record digest without writing."""
    deadline = _deadline(limits, deadline)
    if limits.capture_bytes < 12:
        raise CodecError('capture_budget', 0, 'byte')
    reader = Reader(source, deadline)
    reader.magic(b'BLF1')
    bits, = unpack('<Q', reader.exact(8))
    if bits > limits.line_bits:
        raise CodecError('line_budget', 4, 'byte')
    size = (bits + 7) // 8
    if size > limits.capture_bytes - 12:
        raise CodecError('capture_budget', 4, 'byte')
    decoder = Decoder(recover=recover, limits=limits, deadline=deadline)
    summary = RecordSummary(limits.records_bytes, deadline, sink)
    remaining = bits
    while remaining:
        block = reader.read(min(BLOCK, (remaining + 7) // 8))
        if not block:
            raise CodecError('truncated', reader.offset, 'byte')
        count = min(remaining, len(block) * 8)
        if count % 8 and block[-1] >> (count % 8):
            raise CodecError('padding', reader.offset - 1, 'byte')
        offset = 0
        while offset < count:
            progress = decoder.feed(block, offset, count - offset)
            offset += progress.consumed
            for body in decoder.drain():
                summary.record(body)
        remaining -= count
    if reader.read(1):
        raise CodecError('trailing', reader.offset - 1, 'byte')
    decoder.finish()
    result = decoder.diagnostics()
    result['output'] = summary.result()
    return result
