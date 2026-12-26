"""Write checksums.pcap with valid, damaged, offloaded and cut packets."""
import socket
import struct
import sys

V4 = [socket.inet_aton(a) for a in ("192.0.2.10", "198.51.100.20")]
V6 = [socket.inet_pton(socket.AF_INET6, a) for a in ("2001:db8::1", "2001:db8::2")]
MACS = bytes.fromhex("020000000002020000000001")
CHECKSUM_AT = {6: 16, 17: 6, 1: 2, 58: 2}


def ones_sum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def packet(version, protocol, body, mode="good", cut=0):
    pseudo = b""
    if version == 6:
        pseudo = b"".join(V6) + struct.pack(">II", len(body), protocol)
    elif protocol != 1:
        pseudo = b"".join(V4) + struct.pack(">HH", protocol, len(body))
    # With offload, the capture holds only the sum of the pseudo-header.
    checksum = ones_sum(pseudo) if mode == "offload" else ~ones_sum(pseudo + body) & 0xFFFF
    if mode == "bad":
        checksum ^= 1
    at = CHECKSUM_AT[protocol]
    body = body[:at] + struct.pack(">H", checksum) + body[at + 2:]
    if version == 6:
        header = struct.pack(">IHBB", 6 << 28, len(body), protocol, 64) + b"".join(V6)
        return MACS + b"\x86\xdd" + header + body, cut
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, protocol, 0) + b"".join(V4)
    header = header[:10] + struct.pack(">H", ~ones_sum(header) & 0xFFFF) + header[12:]
    return MACS + b"\x08\0" + header + body, cut


def tcp(data):
    return struct.pack(">HHIIBBHHH", 51514, 443, 1, 1, 5 << 4, 24, 1000, 0, 0) + data


def udp(data):
    return struct.pack(">HHHH", 40000, 9999, 8 + len(data), 0) + data


def icmp(kind, code=0, rest=b"\0\7\0\1", data=b"x" * 8):
    return struct.pack(">BBH", kind, code, 0) + rest + data


PACKETS = [
    packet(4, 6, tcp(b"good")),
    packet(4, 6, tcp(b"evil"), "bad"),
    packet(4, 6, tcp(b"offload"), "offload"),
    packet(4, 17, udp(b"offload"), "offload"),
    packet(6, 6, tcp(b"offload"), "offload"),
    packet(4, 6, tcp(b"y" * 60), cut=30),
    packet(6, 17, udp(b"y" * 60), cut=30),
    packet(4, 1, icmp(8)),
    packet(4, 1, icmp(8), "bad"),
    packet(4, 1, icmp(8, data=b"z" * 60), cut=30),
    packet(6, 58, icmp(128)),
    packet(6, 58, icmp(128), "bad"),
    packet(6, 58, icmp(1, 4, b"\0" * 4)),
    packet(6, 58, icmp(2, 0, struct.pack(">I", 1280))),
    packet(6, 58, icmp(3, 0, b"\0" * 4)),
    packet(6, 58, icmp(135, 0, b"\0" * 4, V6[1])),
]


def write(path, packets):
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for second, (data, cut) in enumerate(packets, 1):
            out.write(struct.pack("<IIII", second, 0, len(data) - cut, len(data)) + data[: len(data) - cut])


if __name__ == "__main__":
    write(sys.argv[1], PACKETS)
