"""Generate the small, synthetic Apple import fixtures from project test bytes."""
from pathlib import Path
from struct import pack

from blocks import block, interface, option, packet, process, refs, section

HERE = Path(__file__).parent
BYTES = HERE.parent / "bytes"

tcp = (BYTES / "ethernet_ipv4_tcp.bin").read_bytes()
v6 = (BYTES / "ethernet_ipv6_icmp.bin").read_bytes()[14:]
mixed = (section() + interface(1, "en0") + interface(0, "lo0")
         + interface(101, "utun3") + interface(258, "pktap")
         + packet(0, tcp, 1) + packet(1, pack("<I", 30) + v6, 2)
         + packet(3, tcp, 3) + packet(2, tcp[14:], 4)
         + section(">") + interface(108, "lo0", ">")
         + packet(0, pack(">I", 2) + tcp[14:], 5, order=">"))
(HERE / "mixed-interfaces.pcapng").write_bytes(mixed)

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
