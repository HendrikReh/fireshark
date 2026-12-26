"""Write dns-records.pcap: answers with common record types, valid and damaged."""
import struct
import sys

from build_checksums import V6, packet, write

QUESTION = 0xC00C  # a pointer to the name in the question, after the header


def name(text, end=b"\0"):
    return b"".join(bytes([len(label)]) + label.encode() for label in text.split(".") if label) + end


def pointer(offset):
    return struct.pack(">H", 0xC000 | offset)


def answer(kind, data, length=None):
    length = len(data) if length is None else length
    return struct.pack(">HHHIH", QUESTION, kind, 1, 300, length) + data


def message(kind, *answers):
    question = name("example.com") + struct.pack(">HH", kind, 1)
    body = struct.pack(">HHHHHH", 7, 0x8180, 1, len(answers), 0, 0) + question + b"".join(answers)
    return packet(4, 17, struct.pack(">HHHH", 53, 40000, 8 + len(body), 0) + body)


def soa(first, second, numbers=5):
    return first + second + struct.pack(f">{numbers}I", 2026010100, 7200, 3600, 1209600, 300, *[0] * (numbers - 5))


CNAME, NS, PTR, MX, SOA, TXT, SRV = 5, 2, 12, 15, 6, 16, 33
COM = pointer(12 + 8)  # "com" inside the question
MESSAGES = [
    message(1, answer(CNAME, name("www.example", COM)), answer(1, bytes([192, 0, 2, 1])), answer(28, V6[0])),
    message(NS, answer(NS, name("ns1", pointer(12))), answer(NS, name("ns.example.net"))),
    message(PTR, answer(PTR, name("host.example.org"))),
    message(MX, answer(MX, b"\0\x0a" + name("mail", pointer(12))), answer(MX, b"\0\0\0")),  # RFC 7505
    message(SOA, answer(SOA, soa(name("ns1", pointer(12)), name("hostmaster", pointer(12))))),
    message(TXT, answer(TXT, b"\x0bv=spf1 -all" + b'\x08say "a\\b'), answer(TXT, b"\0"), answer(TXT, b"\x03\xffB\x1b")),
    message(SRV, answer(SRV, struct.pack(">HHH", 10, 5, 5060) + name("sip.example.com"))),
    # Contents that do not fit the type are listed by size.
    message(CNAME, answer(CNAME, name("www") + b"x"), answer(CNAME, b"\x03ww"), answer(1, b"\1\2\3")),
    message(MX, answer(MX, b"\0"), answer(MX, b"\0\x0a"), answer(SRV, b"\0\1\0\2\0")),
    message(SOA, answer(SOA, name("ns1") + b"\0\0"), answer(SOA, soa(b"\0", b"\0", 6))),
    message(TXT, answer(TXT, b"\x05four"), answer(TXT, b""), answer(99, b"\1\2")),
    message(CNAME, answer(CNAME, pointer(12 + 13 + 4 + 12))),  # points to itself
    # The name continues after the end of its record.
    message(CNAME, answer(CNAME, name("abc"), length=3)),
]

if __name__ == "__main__":
    write(sys.argv[1], MESSAGES)
