"""Write icmp-details.pcap: errors that quote a packet, neighbor discovery, TCP flags."""
import struct
import sys

from build_checksums import V4, V6, ones_sum, packet, write

MAC = bytes.fromhex("020000000001")
ROUTER = bytes.fromhex("fe80000000000000000000000000fffe")
UDP = struct.pack(">HHHH", 40000, 53, 8, 0)
TCP = struct.pack(">HHI", 51514, 443, 1)


def ip4(protocol, data, fragment=0, options=b""):
    """The start of an IPv4 packet that was longer than the quote."""
    size = 20 + len(options)
    header = struct.pack(">BBHHHBBH", 0x40 | size // 4, 0, 100, 7, fragment, 1, protocol, 0)
    header += V4[0] + V4[1] + options
    return header[:10] + struct.pack(">H", ~ones_sum(header) & 0xFFFF) + header[12:] + data


def ip6(protocol, data):
    return struct.pack(">IHBB", 6 << 28, 100, protocol, 1) + b"".join(V6) + data


def icmp4(kind, code, word, data=b""):
    return packet(4, 1, struct.pack(">BBH", kind, code, 0) + word + data)


def icmp6(kind, code, word, data=b""):
    return packet(6, 58, struct.pack(">BBH", kind, code, 0) + word + data)


def tcp(flags, urgent=0, data=b""):
    return packet(4, 6, struct.pack(">HHIIHHHH", 51514, 23, 1, 1, 5 << 12 | flags, 1000, 0, urgent) + data)


NONE = b"\0" * 4
SOURCE_MAC, TARGET_MAC = b"\1\1" + MAC, b"\2\1" + MAC
MTU = struct.pack(">BBHI", 5, 1, 0, 1500)

PACKETS = [
    icmp4(5, 1, bytes([192, 0, 2, 1]), ip4(17, UDP)),
    icmp4(11, 0, NONE, ip4(6, TCP)),
    icmp4(12, 0, b"\x14\0\0\0", ip4(17, UDP, options=b"\x07\x04\x04\0")),
    icmp4(3, 3, NONE, ip4(17, UDP)),
    icmp4(11, 1, NONE, ip4(17, b"no ports", fragment=10)),  # a later fragment
    icmp4(3, 2, NONE, ip4(47, b"\0" * 8)),  # neither TCP nor UDP
    icmp4(11, 0, NONE, ip4(6, TCP)[:22]),  # ends inside the ports
    icmp4(11, 0, NONE, ip4(6, TCP)[:19]),  # ends inside the address
    icmp4(8, 0, b"\0\7\0\1", ip4(17, UDP)),  # an echo quotes nothing
    icmp6(4, 1, struct.pack(">I", 40), ip6(6, TCP)),
    icmp6(3, 0, NONE, ip6(44, struct.pack(">BBHI", 17, 0, 1, 9) + UDP)),  # behind a fragment header
    icmp6(2, 0, struct.pack(">I", 1280), ip6(17, UDP)),
    icmp6(133, 0, NONE, SOURCE_MAC),
    icmp6(134, 0, struct.pack(">BBH", 64, 0x80, 1800), b"\0" * 8 + MTU + SOURCE_MAC),
    icmp6(134, 0, struct.pack(">BBH", 0, 0x40, 0), b"\0" * 8),
    icmp6(135, 0, NONE, V6[1] + SOURCE_MAC),
    icmp6(136, 0, b"\xe0\0\0\0", V6[1] + TARGET_MAC),
    icmp6(136, 0, b"\x20\0\0\0", V6[1]),
    icmp6(137, 0, NONE, ROUTER + V6[1] + TARGET_MAC),
    icmp6(135, 0, NONE, V6[1][:12]),  # ends inside the target
    icmp6(135, 0, NONE, V6[1] + b"\1\0" + MAC),  # an option of length zero
    icmp6(135, 0, NONE, V6[1] + b"\1\2" + MAC),  # an option longer than the message
    tcp(0x038, 5, b"urgent"),
    tcp(0x018, 5, b"leftover"),  # a pointer without the flag
    tcp(0x1C2),  # accurate ECN, as Apple systems send it
]

write(sys.argv[1], PACKETS)
