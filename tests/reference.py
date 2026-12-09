"""Independent, deliberately slow specification oracle for bounded test inputs."""
import struct

FLAG = '01111110'


def bits(data):
    return ''.join(f'{byte:08b}'[::-1] for byte in data)


def octets(line):
    return bytes(int(line[i:i + 8][::-1], 2) for i in range(0, len(line), 8))


def crc(data):
    # Work in reflected-to-normal register coordinates (polynomial 0x1021).
    register = 65535
    for digit in bits(data):
        carry = (register >> 15) ^ int(digit)
        register = (register * 2) % 65536
        if carry:
            register ^= 0x1021
    return int(f'{register ^ 65535:016b}'[::-1], 2)


def stuff(line):
    return line.replace('11111', '111110')


def frame(body):
    return stuff(bits(body + struct.pack('<H', crc(body))))


def wire(bodies):
    return FLAG + ''.join(frame(body) + FLAG for body in bodies) if bodies else ''


def capture(line):
    return b'BLF1' + struct.pack('<Q', len(line)) + octets(line)


def line_of(data):
    assert data[:4] == b'BLF1'
    size = int.from_bytes(data[4:12], 'little')
    assert len(data) == 12 + (size + 7) // 8
    line = bits(data[12:])
    assert '1' not in line[size:]
    return line[:size]


def interpret(data, *, skip=None):
    line = line_of(data)
    if not line:
        return []
    parts = line.split(FLAG)
    assert parts[0] == parts[-1] == ''
    bodies = []
    for index, part in enumerate(parts[1:-1]):
        if index == skip or not part:
            continue
        raw = part.replace('111110', '11111')
        assert stuff(raw) == part and len(raw) % 8 == 0
        expanded = octets(raw)
        assert len(expanded) >= 8 and crc(expanded[:-2]) == int.from_bytes(expanded[-2:], 'little')
        bodies.append(expanded[:-2])
    return bodies


def leb(value):
    if value < 128:
        return bytes([value])
    return bytes([(value % 128) + 128]) + leb(value // 128)


def body(payload=b'', attrs=b'', seq=0, address=1):
    return (b'\x01' + leb(address) + seq.to_bytes(2, 'little') + leb(len(attrs)) +
            leb(len(payload)) + attrs + payload)


def records(bodies):
    return b'BLR1' + b''.join(struct.pack('<I', len(value)) + value for value in bodies)


def read_records(data):
    assert data.startswith(b'BLR1')
    result = []
    at = 4
    while at < len(data):
        assert len(data) - at >= 4
        length = int.from_bytes(data[at:at + 4], 'little')
        at += 4
        assert length and length <= len(data) - at
        result.append(data[at:at + length])
        at += length
    return result
