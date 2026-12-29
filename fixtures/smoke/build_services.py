"""Write services.pcap: DNS lookups and connections that belong together, and failures."""
import socket
import struct
import sys

from build_checksums import ones_sum

MACS = bytes.fromhex("020000000002020000000001")
CLIENT, OTHER, RESOLVER = "192.0.2.10", "192.0.2.11", "192.0.2.53"
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
A, AAAA = 1, 28

frames = []
clock = 1_800_000_000_000  # milliseconds


def wait(milliseconds):
    global clock
    clock += milliseconds


def checksum(data):
    return struct.pack(">H", ~ones_sum(data) & 0xFFFF)


def ip(source, target, protocol, body):
    ends = socket.inet_aton(source) + socket.inet_aton(target)
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, protocol, 0) + ends
    if protocol != 1:
        at = 16 if protocol == 6 else 6
        pseudo = ends + struct.pack(">HH", protocol, len(body))
        body = body[:at] + checksum(pseudo + body) + body[at + 2:]
    return header[:10] + checksum(header) + header[12:] + body


def record(data):
    """Each packet comes one millisecond after the last."""
    frames.append((clock, MACS + data))
    wait(1)
    return data[2:]


def udp(source, target, data):
    body = struct.pack(">HHHH", source[1], target[1], 8 + len(data), 0) + data
    return record(b"\x08\0" + ip(source[0], target[0], 17, body))


def icmp(source, target, kind, code, quoted):
    body = struct.pack(">BBHI", kind, code, 0, 0) + quoted[:28]
    return record(b"\x08\0" + ip(source, target, 1, body[:2] + checksum(body) + body[4:]))


def arp(kind, sender, target):
    body = struct.pack(">HHBBH", 1, 0x0800, 6, 4, kind) + MACS[6:] + socket.inet_aton(sender)
    return record(b"\x08\x06" + body + bytes(6) + socket.inet_aton(target))


def name(text):
    return b"".join(bytes([len(label)]) + label.encode() for label in text.split(".")) + b"\0"


def question(ident, text, kind=A, flags=0x0100, answers=0):
    return struct.pack(">HHHHHH", ident, flags, 1, answers, 0, 0) + name(text) + struct.pack(">HH", kind, 1)


def answer(text, address, ttl=300, alias=None):
    """An address, behind an alias if there is one."""
    records = b""
    if alias:
        records += name(text) + struct.pack(">HHIH", 5, 1, ttl, len(name(alias))) + name(alias)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    data = socket.inet_pton(family, address)
    kind = AAAA if ":" in address else A
    return records + name(alias or text) + struct.pack(">HHIH", kind, 1, ttl, len(data)) + data, bool(alias) + 1


def lookup(ident, text, address=None, client=(CLIENT, 53000), code=0, **options):
    """A query and its response, 10 ms later."""
    kind = AAAA if address and ":" in address else A
    udp(client, (RESOLVER, 53), question(ident, text, kind))
    wait(9)
    records, count = answer(text.lower(), address, **options) if address else (b"", 0)
    return udp((RESOLVER, 53), client, question(ident, text, kind, 0x8180 | code, count) + records)


class Connection:
    def __init__(self, port, server, client=CLIENT, start=1000):
        self.ends = [(client, port), server]
        self.next = [start, 5000]

    def send(self, side, flags, data=b"", again=False):
        """Side 0 is the client. `again` repeats the last packet of that side."""
        if again:
            self.next[side] -= len(data)
        source, target = self.ends[side], self.ends[1 - side]
        body = struct.pack(">HHIIBBHHH", source[1], target[1], self.next[side],
                           self.next[1 - side] if flags & ACK else 0, 5 << 4, flags, 64000, 0, 0) + data
        self.next[side] += len(data) + bool(flags & (SYN | FIN))
        return record(b"\x08\0" + ip(source[0], target[0], 6, body))

    def open(self):
        self.send(0, SYN)
        self.send(1, SYN | ACK)
        self.send(0, ACK)
        return self

    def close(self):
        self.send(0, FIN | ACK)
        self.send(1, FIN | ACK)
        self.send(0, ACK)

    def tls(self, server_name=None):
        extensions = struct.pack(">HHBHH", 43, 5, 4, 0x0304, 0x0303)
        if server_name:
            host = struct.pack(">BH", 0, len(server_name)) + server_name.encode()
            extensions += struct.pack(">HHH", 0, len(host) + 2, len(host)) + host
        self.hello(0, 1, struct.pack(">HHH", 2, 0x1301, 0x0100), extensions)
        self.hello(1, 2, struct.pack(">HB", 0x1301, 0), struct.pack(">HHH", 43, 2, 0x0304))

    def hello(self, side, kind, ciphers, extensions):
        body = struct.pack(">H", 0x0303) + bytes(range(32)) + b"\0" + ciphers
        body += struct.pack(">H", len(extensions)) + extensions
        head = struct.pack(">BHHB", 22, 0x0301, len(body) + 4, kind) + len(body).to_bytes(3, "big")
        self.send(side, PSH | ACK, head + body)

    def request(self, path, host=None, again=False):
        host = f"Host: {host}\r\n" if host else ""
        self.send(0, PSH | ACK, f"GET {path} HTTP/1.1\r\n{host}\r\n".encode(), again)

    def respond(self, status):
        self.send(1, PSH | ACK, f"HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n".encode())


HTTPS = 443

arp(1, CLIENT, RESOLVER)
arp(2, RESOLVER, CLIENT)

# One service with two addresses. The answer uses another name, the addresses for
# IPv6 are not used, and names differ in case.
lookup(1, "api.example", "198.51.100.20", alias="edge.example.net")
lookup(2, "API.example", "2001:db8::20")
first = Connection(50001, ("198.51.100.20", HTTPS)).open()
first.tls("api.example")
too_long = first.send(0, PSH | ACK, b"x" * 1000)
icmp("192.0.2.1", CLIENT, 3, 4, too_long)  # only asks for smaller packets
first.close()
second = Connection(50002, ("198.51.100.21", 8443)).open()
second.tls("API.example")
second.send(0, RST | ACK)
lookup(3, "api.example", "198.51.100.20")  # after the connections

# QUIC hides the name, but one lookup fits
lookup(4, "quic.example", "198.51.100.30")
udp((CLIENT, 50003), ("198.51.100.30", HTTPS), bytes.fromhex("c000000001040102030402aabb0020") + bytes(32))

# Two names for one address
lookup(5, "one.example", "198.51.100.40")
lookup(6, "two.example", "198.51.100.40")
Connection(50004, ("198.51.100.40", HTTPS)).open().tls()

# An answer that is too old
lookup(7, "old.example", "198.51.100.50", ttl=1)
wait(2000)
Connection(50005, ("198.51.100.50", HTTPS)).open()

# Failures: refused twice from the same port, no reply, unreachable
for start in (1000, 9000):
    refused = Connection(50006, ("198.51.100.60", 81), start=start)
    refused.send(0, SYN)
    refused.next[1] = 0
    refused.send(1, RST | ACK)
silent = Connection(50007, ("198.51.100.70", HTTPS))
for _ in range(3):
    silent.send(0, SYN)
    silent.next[0] -= 1
    wait(1000)
quoted = udp((CLIENT, 50008), ("198.51.100.80", 9999), b"hello")
icmp("198.51.100.80", CLIENT, 3, 3, quoted)
blocked = Connection(50009, ("198.51.100.90", HTTPS)).send(0, SYN)
icmp("192.0.2.1", CLIENT, 3, 1, blocked)

# DNS failures, and a late response that the client rejects
lookup(8, "missing.example", code=3)
for _ in range(2):
    udp((CLIENT, 53001), (RESOLVER, 53), question(9, "lost.example"))
    wait(1000)
late = lookup(10, "late.example", "198.51.100.99")
icmp(CLIENT, RESOLVER, 3, 3, late)

# HTTP requests, one of them recorded twice
web = Connection(50010, ("198.51.100.100", 80)).open()
web.request("/", "WWW.example:80")
web.respond("200 OK")
web.request("/missing", "www.example")
web.request("/missing", "www.example", again=True)
web.respond("404 Not Found")
web.request("/broken", "www.example")
web.respond("100 Continue")
web.respond("503 Service Unavailable")
web.request("/unanswered", "www.example")

# Another client uses the same service without a lookup, and looks up another
# name that only the first client connects to
Connection(50011, ("198.51.100.20", HTTPS), client=OTHER).open().tls("api.example")
lookup(11, "quic.example", "198.51.100.30", client=(OTHER, 53000))

# Recorded from the middle, starting with the server
Connection(50012, ("198.51.100.110", HTTPS)).send(1, PSH | ACK, b"data")

with open(sys.argv[1], "wb") as out:
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for at, frame in frames:
        out.write(struct.pack("<IIII", at // 1000, at % 1000 * 1000, len(frame), len(frame)) + frame)
