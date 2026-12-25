"""Write declared-lengths.pcap: wrong length fields and traffic that is easy to miscount."""
import socket
import struct
import sys

CLIENT, SERVER, RESOLVER = (
    socket.inet_aton(a) for a in ("192.0.2.10", "198.51.100.20", "192.0.2.53")
)
CLIENT6, SERVER6 = (
    socket.inet_pton(socket.AF_INET6, a) for a in ("2001:db8::10", "2001:db8::20")
)
MACS = bytes.fromhex("020000000002020000000001")


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip(source, destination, protocol, body, trailer=b""):
    """The checksum covers `body` but not the `trailer` that IP also carries."""
    at = {6: 16, 17: 6}[protocol]
    pseudo = source + destination + struct.pack(">II", len(body), protocol)
    body = body[:at] + struct.pack(">H", checksum(pseudo + body)) + body[at + 2:] + trailer
    if len(source) == 16:
        header = struct.pack(">IHBB", 6 << 28, len(body), protocol, 64) + source + destination
        return MACS + b"\x86\xdd" + header + body
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, protocol, 0)
    header += source + destination
    header = header[:10] + struct.pack(">H", checksum(header)) + header[12:]
    return MACS + b"\x08\0" + header + body


def tcp(port, flags, data=b"", seq=1):
    return struct.pack(">HHIIBBHHH", port, 443, seq, 1, 5 << 4, flags, 1000, 0, 0) + data


def udp(data, length=None, ports=(40000, 9999)):
    return struct.pack(">HHHH", *ports, length or 8 + len(data), 0) + data


def hello(name, list_len=None, extensions_declared=True):
    """A ClientHello. Without `extensions_declared` its lengths end before them."""
    name = name.encode()
    entry = struct.pack(">BH", 0, len(name)) + name
    server_name = struct.pack(">H", len(entry) if list_len is None else list_len) + entry
    extension = struct.pack(">HH", 0, len(server_name)) + server_name
    extensions = struct.pack(">H", len(extension)) + extension
    body = b"\x03\x03" + b"r" * 32 + b"\0" + struct.pack(">HH", 2, 0x1301) + b"\x01\0"
    size = len(body) + (len(extensions) if extensions_declared else 0)
    return (
        struct.pack(">BHH", 22, 0x0301, size + 4)
        + b"\x01"
        + size.to_bytes(3, "big")
        + body
        + extensions
    )


def no_such_name(number):
    name = b"".join(bytes([len(p)]) + p for p in (b"n%d" % number, b"example")) + b"\0"
    message = struct.pack(">6H", number, 0x8183, 1, 0, 0, 0) + name + struct.pack(">HH", 1, 1)
    return ip(RESOLVER, CLIENT, 17, udp(message, ports=(53, 5353)))


PACKETS = [
    # UDP that is shorter, then longer, than its IP packet.
    ip(CLIENT, SERVER, 17, udp(b"short"), b"trailer"),
    ip(CLIENT, SERVER, 17, udp(b"long", length=100)),
    # A server name after the end of its record, after the end of its list, and a normal one.
    ip(CLIENT, SERVER, 6, tcp(50001, 24, hello("record.example", extensions_declared=False))),
    ip(CLIENT, SERVER, 6, tcp(50002, 24, hello("list.example", list_len=0))),
    ip(CLIENT, SERVER, 6, tcp(50003, 24, hello("m\u00fcnchen.example"))),
    # A SYN and ACKs from one side, but never a SYN+ACK.
    *(ip(CLIENT6, SERVER6, 6, tcp(50004, 16 if n else 2, seq=n + 1)) for n in range(12)),
    # More answers than one finding lists as evidence.
    *(no_such_name(n) for n in range(101)),
]

with open(sys.argv[1], "wb") as out:
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for second, data in enumerate(PACKETS, 1):
        out.write(struct.pack("<IIII", second, 0, len(data), len(data)) + data)
