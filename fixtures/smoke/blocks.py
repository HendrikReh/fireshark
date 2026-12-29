"""Blocks of pcapng files with Apple process data, for the other scripts."""
from struct import pack


def padded(data):
    return data + bytes(-len(data) % 4)


def block(kind, data, order="<"):
    assert len(data) % 4 == 0
    size = 12 + len(data)
    return pack(order + "II", kind, size) + data + pack(order + "I", size)


def option(tag, data, order="<"):
    return pack(order + "HH", tag, len(data)) + padded(data)


def section(order="<"):
    return block(0x0A0D0D0A, pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1), order)


def interface(link, name, order="<"):
    return block(1, pack(order + "HHI", link, 0, 65535)
                 + option(2, name.encode(), order) + bytes(4), order)


def packet(index, data, tick, options=b"", order="<", length=None):
    """`length` is the size on the wire if only a part was recorded."""
    header = pack(order + "IIIII", index, tick >> 32, tick & 0xFFFFFFFF, len(data), length or len(data))
    return block(6, header + padded(data) + options + bytes(4), order)


def process(pid, name, ident=None, path=None, order="<"):
    data = pack(order + "I", pid) + option(2, name.encode(), order)
    if path:
        data += option(3, path.encode(), order)
    if ident:
        data += option(4, bytes.fromhex(ident), order)
    return block(0x80000001, data + bytes(4), order)


def refs(process_id=None, effective=None, direction=0, flow=None, order="<"):
    return b"".join(option(tag, pack(order + "I", value), order)
                    for tag, value in [(0x8001, process_id), (0x8003, effective),
                                       (2, direction), (0x8005, flow)] if value is not None)
