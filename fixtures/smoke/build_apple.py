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

def udp(payload):
    ip = bytearray(tcp[:34])
    ip[16:18] = pack("!H", 28 + len(payload))
    ip[23] = 17
    return bytes(ip) + pack("!HHHH", 55000, 443, 8 + len(payload), 0) + payload


# Visible fields only. Bytes following the length are opaque test data.
long_header = bytes.fromhex("e000000001040102030402aabb20") + bytes(32)
quic = udp(long_header)
(BYTES / "ethernet_ipv4_udp_quic.bin").write_bytes(quic)
(BYTES / "ethernet_ipv4_udp_quic_v2.bin").write_bytes(
    udp(bytes.fromhex("f06b3343cf") + long_header[5:]))
(BYTES / "ethernet_ipv4_udp_quic_short.bin").write_bytes(udp(long_header[:9]))
(BYTES / "ethernet_ipv4_udp_quic_bad.bin").write_bytes(udp(long_header[:5] + bytes([21, 0])))
(BYTES / "ethernet_ipv4_udp_not_quic.bin").write_bytes(udp(b"unrelated UDP data"))

# An independent UDP checksum error must survive schema 1 replay.
headers = (start + packet(0, quic, 1)
           + packet(0, (BYTES / "ethernet_ipv4_udp_quic_short.bin").read_bytes(), 2)
           + packet(0, (BYTES / "ethernet_ipv4_udp_quic_bad.bin").read_bytes(), 3)
           + packet(0, (BYTES / "ipv4_udp_bad_checksum.bin").read_bytes(), 4))
(HERE / "udp-headers.pcapng").write_bytes(headers)

dns = (BYTES / "ethernet_ipv4_udp_dns_response.bin").read_bytes()[:-4] + tcp[30:34]
tls = (BYTES / "ethernet_ipv4_tcp_tls_client_hello.bin").read_bytes()
syn = tcp[:34] + tls[34:36] + tcp[36:]
reset = bytearray(syn)
reset[26:34] = syn[30:34] + syn[26:30]
reset[34:38] = syn[36:38] + syn[34:36]
reset[47] = 0x14
history = (start + interface(101, "utun3") + client + helper + process(7, "Resolver")
           + packet(0, dns, 1_000_000, refs(2, None, 1))
           + packet(0, dns.replace(b"example", b"another"), 2_000_000, refs(2, None, 1))
           + packet(0, syn, 3_000_000, refs(1, 0, 2, 81))
           + packet(1, syn[14:], 3_000_001, refs(None, None, 2))
           + packet(0, tls, 3_000_002, refs(1, 0, 2, 81))
           + packet(0, reset, 4_000_000, refs(1, 0, 1, 81))
           + packet(0, quic, 303_000_000, refs(0, None, 2, 82))
           + packet(0, syn, 304_000_000, refs(0) + option(0x8001, pack("<I", 1)))
           + start + process(41, "NewProcess") + packet(0, tcp, 305_000_000, refs(0, None, 2)))
(HERE / "apple-history.pcapng").write_bytes(history)
