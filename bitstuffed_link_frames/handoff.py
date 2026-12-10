"""Incremental BLF1 v1 handoff sender and strict handoff receiver.

A :class:`HandoffSender` consumes one non-seekable BLR1 byte stream in
arbitrary slices.  Complete records are parsed and validated as bytes
arrive; :meth:`HandoffSender.deliver` packages every record fully received so
far into one or more independent BLF1 v1 files, each at most
``max_file_bytes`` (default 21,000, the handoff slot capacity including the
12-byte header and the last packed byte).  A record is never split across
files and the grouping is a deterministic greedy fill: for one fixed input
and one fixed request byte position, changing the supply slicing cannot change
file boundaries or bytes.

A :class:`HandoffReceiver` accepts one handoff file in arbitrary chunks and
waits for :meth:`HandoffReceiver.end` (the explicit end-of-handoff
confirmation) before running the existing strict ``decode_capture`` and
returning the complete standard BLR1 of that single file.  Nothing is handed
to the replay side until the whole file passes; a rejected handoff leaves the
receiver ready to re-feed the same transfer.

Diagnostics reuse :class:`CodecError` with ``unit='byte'`` offsets relative to
the start of the handoff file (magic/header/outer errors) or
``unit='bit'`` offsets relative to the first valid line bit (line/frame
errors, located at the closing flag's first bit).  New handoff categories:

* ``handoff_oversize``   - more than ``max_file_bytes`` file bytes were fed;
                            offset is the first byte beyond the cap (byte).
* ``handoff_declaration``- the BLF1 ``bit_count`` header declares a packed
                            length that cannot fit the slot (offset 4, byte).
* ``handoff_record_limit`` - one legal record cannot be encoded into a single
                            cap-sized BLF1 even alone (BLR1 stream offset,
                            byte).

All other failures use the existing SPEC-v1 categories (``magic``,
``truncated``, ``padding``, ``trailing``, ``crc``, ``attribute_*``, ...).
"""
from dataclasses import dataclass, replace
from io import BytesIO
from struct import pack, unpack
from time import monotonic

from .core import CodecError, Limits, validate_body
from .streams import BitWriter, decode_capture

#: Maximum complete BLF1 v1 handoff file length: 12-byte header plus the
#: packed line bytes (the last packed byte is included), i.e. the slot size.
HANDOFF_FILE_CAP = 21_000

_MAGIC_BLR = b'BLR1'
_MAGIC_BLF = b'BLF1'
_HEADER = 12


@dataclass(frozen=True)
class HandoffDelivery:
    """The strictly validated BLR1 content of one accepted handoff file."""

    blr: bytes
    records: int
    valid_bits: int
    blr_bytes: int
    sha256: str
    file_bytes: int


def concat_blr(*blrs):
    """Concatenate complete per-handoff BLR1 byte strings into one BLR1.

    Each argument must start with the ``BLR1`` magic; the per-file record
    frames are joined under a single magic.  Record order is preserved.
    """
    if not blrs:
        return _MAGIC_BLR
    out = bytearray(_MAGIC_BLR)
    for blr in blrs:
        if not isinstance(blr, (bytes, bytearray)) or bytes(blr[:4]) != _MAGIC_BLR:
            raise CodecError('magic', 0, 'byte')
        out.extend(blr[4:])
    return bytes(out)


def _segment_bits(body, limits, deadline):
    """Bit count of ``frame(body)`` including its shared trailing flag."""
    probe = BitWriter(lambda _data: None, limits, deadline)
    probe.frame(body)
    return probe.bits


class _FileBuilder:
    """One BLF1 file assembled with the production BitWriter."""

    __slots__ = ('packed', 'writer')

    def __init__(self, limits, deadline):
        self.packed = bytearray()
        self.writer = BitWriter(self.packed.extend, limits, deadline)

    @property
    def bits(self):
        return self.writer.bits

    def first_record(self, body):
        # The opening flag is written once per file; the previous record's
        # trailing flag is shared as the next record's opening flag.
        self.writer.flag()
        self.writer.frame(body)

    def add_record(self, body):
        self.writer.frame(body)

    def build(self):
        self.writer.finish()
        return _MAGIC_BLF + pack('<Q', self.writer.bits) + bytes(self.packed)


def pack_records(records, max_file_bytes, limits):
    """Greedy deterministic packing of ``(body, stream_offset)`` records.

    Returns the list of independent BLF1 file bytes.  Every record is emitted
    whole; a record that does not fit even in an empty file raises
    ``handoff_record_limit`` at its BLR1 stream offset.
    """
    if type(max_file_bytes) is not int or max_file_bytes < _HEADER:
        raise ValueError('max_file_bytes must be an int >= 12')
    budget_bits = (max_file_bytes - _HEADER) * 8
    deadline = monotonic() + limits.seconds
    file_limits = replace(limits, capture_bytes=max_file_bytes)
    files = []
    builder = None
    for body, offset in records:
        segment_bits = _segment_bits(body, limits, deadline)
        if builder is None:
            if _HEADER * 0 + 8 + segment_bits > budget_bits:
                raise CodecError('handoff_record_limit', offset, 'byte')
            builder = _FileBuilder(file_limits, deadline)
            builder.first_record(body)
        elif builder.bits + segment_bits <= budget_bits:
            builder.add_record(body)
        else:
            files.append(builder.build())
            builder = _FileBuilder(file_limits, deadline)
            if 8 + segment_bits > budget_bits:
                raise CodecError('handoff_record_limit', offset, 'byte')
            builder.first_record(body)
    if builder is not None:
        files.append(builder.build())
    return files


class HandoffSender:
    """Incremental BLR1 feeder that emits cap-bounded BLF1 handoff files.

    Typical use::

        sender = HandoffSender()
        sender.feed(chunk)          # arbitrary BLR1 slices, any boundaries
        files = sender.deliver()    # all complete records so far, now
        sender.feed(more)           # a partial next record resumes here
        files = sender.finish()      # normal end; flush remaining records

    Already returned file bytes are independent and stay usable after a later
    failure.  The sender keeps at most the not-yet-delivered complete records
    of the current supply segment plus one partial BLR1 record and one open
    file builder bounded by ``max_file_bytes``.
    """

    def __init__(self, *, max_file_bytes=HANDOFF_FILE_CAP, limits=None):
        if type(max_file_bytes) is not int or max_file_bytes < _HEADER:
            raise ValueError('max_file_bytes must be an int >= 12')
        self.max_file_bytes = max_file_bytes
        self.limits = limits if limits is not None else Limits()
        self._in = bytearray()
        self._pos = 0
        self._magic_done = False
        self._pending = []
        self._record_count = 0
        self._expanded = 0
        self._ended = False
        self._failed = False

    @property
    def accepted_bytes(self):
        """Total BLR1 bytes accepted so far (including buffered tail)."""
        return self._pos + len(self._in)

    @property
    def record_count(self):
        """Number of complete, validated BLR1 records parsed."""
        return self._record_count

    @property
    def pending_records(self):
        """Complete records waiting for the next deliver/finish."""
        return len(self._pending)

    def feed(self, data):
        """Append one arbitrary slice of the BLR1 byte stream."""
        if self._failed:
            raise RuntimeError('handoff sender failed; already delivered files remain usable')
        if self._ended:
            raise RuntimeError('handoff sender has already finished')
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError('feed expects bytes-like data')
        if not data:
            return
        self._in.extend(data)
        self._pump()

    def deliver(self):
        """Package and return all complete records received since last call.

        Returns a list of BLF1 file bytes (possibly several due to the slot
        cap).  Returns ``[]`` when no new complete record exists; it never
        emits an empty file.  A partial trailing record is left buffered.
        """
        if self._failed:
            raise RuntimeError('handoff sender failed; already delivered files remain usable')
        if not self._pending:
            return []
        files = pack_records(self._pending, self.max_file_bytes, self.limits)
        self._pending.clear()
        return files

    def finish(self):
        """Declare normal end of the BLR1 stream and deliver leftovers.

        Raises ``truncated`` when the stream ends inside the magic or a
        record.  After a successful call the sender is ended; further
        ``feed`` calls raise and a second ``finish`` returns ``[]``.
        """
        if self._failed:
            raise RuntimeError('handoff sender failed; already delivered files remain usable')
        if self._ended:
            return []
        self._pump()
        if not self._magic_done or self._in:
            # End inside the magic or inside a record (length field/body).
            error = CodecError('truncated', self._pos + len(self._in), 'byte')
            self._failed = True
            raise error
        self._ended = True
        return self.deliver()

    def _raise_fatal(self, error):
        self._failed = True
        raise error

    def _pump(self):
        if not self._magic_done:
            if len(self._in) < 4:
                return
            if bytes(self._in[:4]) != _MAGIC_BLR:
                expected = _MAGIC_BLR
                position = next(i for i in range(4) if self._in[i] != expected[i])
                self._raise_fatal(CodecError('magic', position, 'byte'))
            del self._in[:4]
            self._pos += 4
            self._magic_done = True
        while True:
            if len(self._in) < 4:
                return
            start = self._pos
            size = unpack('<I', self._in[:4])[0]
            # Mirror encode_records' preflight order and categories.
            if not size or size + 2 > self.limits.expanded_frame:
                self._raise_fatal(CodecError('frame_limit', start, 'byte'))
            if size > 10 + self.limits.attributes + self.limits.payload:
                self._raise_fatal(CodecError('body_length', start, 'byte'))
            if start + 4 + size > self.limits.records_bytes:
                self._raise_fatal(CodecError('records_budget', start, 'byte'))
            if self._expanded + size + 2 > self.limits.expanded_total:
                self._raise_fatal(CodecError('expanded_budget', start, 'byte'))
            if self._record_count >= self.limits.frames:
                self._raise_fatal(CodecError('frame_budget', start, 'byte'))
            if len(self._in) < 4 + size:
                # Only part of this record (length field or body) is here.
                return
            body = bytes(self._in[4:4 + size])
            try:
                validate_body(body, self.limits)
            except CodecError as error:
                self._raise_fatal(
                    CodecError(error.category, start + 4 + error.offset, 'byte'))
            del self._in[:4 + size]
            self._pos += 4 + size
            self._record_count += 1
            self._expanded += size + 2
            self._pending.append((body, start))


class HandoffReceiver:
    """Chunked strict receiver for one BLF1 handoff at a time.

    Feed file chunks with :meth:`feed` (any cuts), then call :meth:`end` to
    confirm the handoff is complete.  On success the returned
    :class:`HandoffDelivery` carries the complete standard BLR1 for that
    file.  On rejection the diagnostic is available as ``last_error`` and the
    staging buffer is cleared, so the same instance can immediately re-feed
    the handoff (or a corrected one).  Records from earlier successful
    handoffs are counted but never retained as bodies by the receiver.
    """

    def __init__(self, *, max_file_bytes=HANDOFF_FILE_CAP, limits=None):
        if type(max_file_bytes) is not int or max_file_bytes < _HEADER:
            raise ValueError('max_file_bytes must be an int >= 12')
        self.max_file_bytes = max_file_bytes
        self.limits = limits if limits is not None else Limits()
        self._file = bytearray()
        self._header_checked = False
        self.delivered_records = 0
        self.delivered_handoffs = 0
        self.last_error = None

    def reset(self):
        """Discard the handoff currently being assembled."""
        self._file = bytearray()
        self._header_checked = False

    def feed(self, chunk):
        """Append the next chunk of the current handoff file."""
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError('feed expects bytes-like data')
        if not chunk:
            return
        if len(self._file) + len(chunk) > self.max_file_bytes:
            self._reject(CodecError('handoff_oversize', self.max_file_bytes, 'byte'))
        self._file.extend(chunk)
        if not self._header_checked and len(self._file) >= _HEADER:
            self._check_header()

    def end(self):
        """Confirm end of handoff and strictly validate the whole file."""
        if not self._file:
            self._reject(CodecError('truncated', 0, 'byte'))
        data = bytes(self._file)
        blr = bytearray()
        try:
            result = decode_capture(BytesIO(data), blr.extend, limits=self.limits)
        except CodecError as error:
            self._reject(error)
        delivery = HandoffDelivery(
            blr=bytes(blr),
            records=result['output']['records'],
            valid_bits=result['valid_bits'],
            blr_bytes=result['output']['bytes'],
            sha256=result['output']['sha256'],
            file_bytes=len(data))
        self.delivered_records += delivery.records
        self.delivered_handoffs += 1
        self.reset()
        return delivery

    def _check_header(self):
        data = self._file
        if bytes(data[:4]) != _MAGIC_BLF:
            position = next(i for i in range(4) if data[i] != _MAGIC_BLF[i])
            self._reject(CodecError('magic', position, 'byte'))
        bits = unpack('<Q', data[4:_HEADER])[0]
        packed = (bits + 7) // 8
        if bits > self.limits.line_bits:
            self._reject(CodecError('line_budget', 4, 'byte'))
        if packed > self.limits.capture_bytes - _HEADER:
            self._reject(CodecError('capture_budget', 4, 'byte'))
        if _HEADER + packed > self.max_file_bytes:
            self._reject(CodecError('handoff_declaration', 4, 'byte'))
        self._header_checked = True

    def _reject(self, error):
        self.last_error = error.diagnostic()
        self.reset()
        raise error
