"""Write http-chunks.pcap: one HTTP connection whose bodies look like TShark's own output."""
import socket
import struct
import sys

CLIENT, SERVER = (socket.inet_aton(a) for a in ("192.0.2.10", "198.51.100.20"))
PORTS = {CLIENT: 51514, SERVER: 80}
MACS = bytes.fromhex("020000000002020000000001")
FIN, SYN, PSH, ACK = 1, 2, 8, 16
SEPARATOR = b"=" * 67

frames = []
sequence = {CLIENT: 1000, SERVER: 5000}


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return struct.pack(">H", ~total & 0xFFFF)


def send(source, flags, data=b""):
    target = SERVER if source == CLIENT else CLIENT
    tcp = struct.pack(
        ">HHIIBBHHH", PORTS[source], PORTS[target], sequence[source],
        sequence[target] if flags & ACK else 0, 5 << 4, flags, 64000, 0, 0) + data
    pseudo = source + target + struct.pack(">HH", 6, len(tcp))
    tcp = tcp[:16] + checksum(pseudo + tcp) + tcp[18:]
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), len(frames) + 1, 0, 64, 6, 0)
    ip += source + target
    frames.append(MACS + b"\x08\0" + ip[:10] + checksum(ip) + ip[12:] + tcp)
    sequence[source] += len(data) + bool(flags & (SYN | FIN))


def message(source, start, body):
    head = b"%s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % (start, len(body))
    send(source, PSH | ACK, head + body)


send(CLIENT, SYN)
send(SERVER, SYN | ACK)
send(CLIENT, ACK)
# Lines that look like a chunk length, and no line break at the end
message(CLIENT, b"POST /first HTTP/1.1\r\nHost: example.com", b"one\n\t7\n\n3\ntwo")
message(SERVER, b"HTTP/1.1 200 OK",
        b"first\n\n\tstarts with a tab\n42\n\t17\ncaf\xc3\xa9 \xff\0\x1b\n" + SEPARATOR
        + b"\nNode 1: text\n\r\nlone\rreturn\nno line break at the end")
# A line break at the end, and a last chunk that ends like the output itself
message(CLIENT, b"POST /second HTTP/1.1\r\nHost: example.com", b"three\nfour\n")
message(SERVER, b"HTTP/1.1 200 OK", b"\nfive\n" + SEPARATOR + b"\n\n")
send(CLIENT, FIN | ACK)
send(SERVER, FIN | ACK)
send(CLIENT, ACK)

with open(sys.argv[1], "wb") as out:
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for tick, frame in enumerate(frames):
        out.write(struct.pack("<IIII", 1700000000, tick * 1000, len(frame), len(frame)) + frame)
