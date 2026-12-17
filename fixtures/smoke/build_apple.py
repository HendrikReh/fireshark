"""Generate the small, synthetic Apple import fixtures from project test bytes."""
from pathlib import Path
from struct import pack

HERE = Path(__file__).parent
BYTES = HERE.parent / "bytes"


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


def packet(index, data, tick, options=b"", order="<"):
    header = pack(order + "IIIII", index, 0, tick, len(data), len(data))
    return block(6, header + padded(data) + options + bytes(4), order)


tcp = (BYTES / "ethernet_ipv4_tcp.bin").read_bytes()
v6 = (BYTES / "ethernet_ipv6_icmp.bin").read_bytes()[14:]
mixed = (section() + interface(1, "en0") + interface(0, "lo0")
         + interface(101, "utun3") + interface(258, "pktap")
         + packet(0, tcp, 1) + packet(1, pack("<I", 30) + v6, 2)
         + packet(3, tcp, 3) + packet(2, tcp[14:], 4)
         + section(">") + interface(108, "lo0", ">")
         + packet(0, pack(">I", 2) + tcp[14:], 5, order=">"))
(HERE / "mixed-interfaces.pcapng").write_bytes(mixed)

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


client = process(41, "TraceClient", "00112233445566778899aabbccddeeff",
                 "/Applications/Trace.app/Contents/MacOS/TraceClient")
helper = process(52, "TraceHelper")
start = section() + interface(1, "en0")
apple = (start + client + helper
         + packet(0, tcp, 1, refs(1, 0, 2, 99))
         + packet(0, tcp, 2, refs(0, None, 1))
         + packet(0, tcp, 3)
         + start + process(41, "NewProcess")
         + packet(0, tcp, 4, refs(0, None, 2)))
(HERE / "apple-processes.pcapng").write_bytes(apple)

conflicts = (start + client + helper
             + packet(0, tcp, 1, refs(0, 1) + option(0x8001, pack("<I", 1)))
             + packet(0, tcp, 2, option(0x8001, b"x"))
             + start + packet(0, tcp, 3, refs(1))
             + block(0x80000001, pack("<IHH", 12, 2, 256))
             + process(41, "ReusedPID") + packet(0, tcp, 4, refs(0, 1))
             + section(">") + interface(1, "en0", ">")
             + process(9, "BigEndian", order=">")
             + packet(0, tcp, 5, refs(0, None, 2, 123, ">"), ">"))
(HERE / "apple-conflicts.pcapng").write_bytes(conflicts) # invalid references are intentional
