"""Generate the synthetic split TLS hello fixture. No real traffic is used."""
from pathlib import Path
from struct import pack

from blocks import interface, packet, section

HERE = Path(__file__).parent

CLIENT, SERVER = bytes([192, 0, 2, 10]), bytes([198, 51, 100, 20])
SYN, RST, ACK, PSH_ACK = 0x02, 0x04, 0x10, 0x18


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def tcp(port, seq, flags, payload=b"", reply=False):
    source, target = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    ports = (443, port) if reply else (port, 443)
    seq &= 0xFFFFFFFF

    def segment(check):
        return pack("!HHIIBBHHH", *ports, seq, 0 if flags == SYN else 1, 5 << 4, flags, 65535, check, 0) + payload

    pseudo = source + target + pack("!BBH", 0, 6, 20 + len(payload))
    body = segment(checksum(pseudo + segment(0)))

    def header(check):
        return pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0x4000, 64, 6, check) + source + target

    data = bytes.fromhex("020000000001020000000002") + b"\x08\x00" + header(checksum(header(0))) + body
    return data + bytes(max(0, 60 - len(data)))  # Ethernet pads short frames


def extension(kind, data):
    return pack("!HH", kind, len(data)) + data


def record(kind, body):
    return pack("!BHHB", 0x16, 0x0301, len(body) + 4, kind) + len(body).to_bytes(3, "big") + body


def client_hello(name):
    """A post-quantum key share pushes the server name past the first segment."""
    share = pack("!HH", 0x11EC, 1216) + b"\xA5" * 1216 + pack("!HH", 0x1D, 32) + b"\x5A" * 32
    host = pack("!BH", 0, len(name)) + name
    extensions = (extension(0x33, pack("!H", len(share)) + share)
                  + extension(0x2B, b"\x04\x03\x04\x03\x03")
                  + extension(0x15, bytes(200))
                  + extension(0x10, b"\x00\x03\x02h2")
                  + extension(0x00, pack("!H", len(host)) + host))
    return record(1, pack("!H", 0x0303) + bytes(range(32)) + b"\x00" + pack("!HHH", 4, 0x1301, 0x1302)
                  + b"\x01\x00" + pack("!H", len(extensions)) + extensions)


def server_hello():
    share = pack("!HH", 0x11EC, 1120) + b"\xC3" * 1120
    extensions = extension(0x33, share) + extension(0x2B, pack("!H", 0x0304))
    return record(2, pack("!H", 0x0303) + bytes(range(32)) + b"\x00" + pack("!HB", 0x1301, 0)
                  + pack("!H", len(extensions)) + extensions)


def cut(data, *ends):
    return [(start, data[start:end]) for start, end in zip((0, *ends), (*ends, len(data)))]


frames = []


def send(port, isn, parts, order=None, **kw):
    for i in order or range(len(parts)):
        offset, data = parts[i]
        frames.append((tcp(port, isn + 1 + offset, PSH_ACK, data, **kw), None))


def syn(port, isn):
    frames.append((tcp(port, isn, SYN), None))


# 1-3: in order
syn(50001, 1000)
send(50001, 1000, cut(client_hello(b"in-order.example"), 1400))
# 4-5: the answer is split too
send(50001, 5000, cut(server_hello(), 700), reply=True)
# 6-8: the second segment arrives first
syn(50002, 2000)
send(50002, 2000, cut(client_hello(b"reordered.example"), 1400), order=[1, 0])
# 9-14: the sequence number wraps, a three-byte segment is padded, and the
# first segment is sent twice
syn(50003, 0xFFFFFF00)
send(50003, 0xFFFFFF00, cut(client_hello(b"wrapped.example"), 700, 703, 1400), order=[0, 1, 0, 2, 3])
# 15: the rest was never recorded
send(50004, 4000, cut(client_hello(b"missing.example"), 1400), order=[0])
# 16-17: the recording itself cut the first segment short
first, second = cut(client_hello(b"cut.example"), 1400)
frames.append((tcp(50005, 5001, PSH_ACK, first[1]), 200))
frames.append((tcp(50005, 5001 + second[0], PSH_ACK, second[1]), None))
# 18-21: a new connection on the same ports must not take the old one's data
old, new = client_hello(b"old.example"), client_hello(b"new.example")
syn(50006, 6000)
send(50006, 6000, cut(old, 1400), order=[0])
frames.append((tcp(50006, 7401, RST), None))
send(50006, 6000, cut(new, 1400), order=[1])


def recording(records):
    return section() + interface(1, "en0") + b"".join(
        packet(0, data[:limit], tick, length=len(data))
        for tick, (data, limit) in enumerate(records, 1))


(HERE / "split-tls.pcapng").write_bytes(recording(frames))

# Keep the historical case above unchanged. Empty ACKs on the same connection
# must not displace a ClientHello fragment when reading its completion again.
gap = [frames[0], frames[1]]
gap.extend((tcp(50001, 2401, ACK), None) for _ in range(96))
gap.append((tcp(50002, 2401, ACK), None))  # Different connection
gap.append(frames[2])
(HERE / "split-tls-acks.pcapng").write_bytes(recording(gap))
