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
