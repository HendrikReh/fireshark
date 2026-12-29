"""Packets of DNS lookups and connections, for the other scripts."""
import socket
import struct

from build_checksums import ones_sum

MACS = bytes.fromhex("020000000002020000000001")
CLIENT, OTHER, RESOLVER = "192.0.2.10", "192.0.2.11", "192.0.2.53"
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
A, AAAA = 1, 28
HTTPS = 443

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
