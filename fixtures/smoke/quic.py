"""First QUIC packets (RFC 9001, RFC 9369) in plain Python, for the other scripts.

This is slow and not for secrets. It shares no code with Fireshark, so that both
can be checked against each other. `examples` checks it against the RFCs.
"""
import hmac
from hashlib import sha256
from struct import pack

V1, V2 = 1, 0x6B3343CF
SALTS = {V1: "38762cf7f55934b34d179ae6a4c80cadccbb7f0a", V2: "0dede3def700a6db819381be6e269dcbf9bd2ed9"}
RETRY = {V1: ("be0c690b9f66575a1d766b54e368c84e", "461599d35d632bf2239825bb"),
         V2: ("8fb4b01b56ac48e260fbcbcead7ccc92", "d86969bc2d7c6d9990efb04a")}
KINDS = {V1: ["initial", "0-rtt", "handshake", "retry"], V2: ["retry", "initial", "0-rtt", "handshake"]}


def double(a):
    return (a << 1) ^ (0x11B if a & 0x80 else 0)


def substitution_box():
    box, p, q = [0x63] * 256, 1, 1
    while True:
        p ^= double(p)  # times 3
        for shift in (1, 2, 4):  # divided by 3
            q ^= q << shift & 0xFF
        q ^= 0x09 if q & 0x80 else 0
        turned = [(q << n | q >> 8 - n) & 0xFF for n in range(5)]
        box[p] = turned[0] ^ turned[1] ^ turned[2] ^ turned[3] ^ turned[4] ^ 0x63
        if p == 1:
            return box


BOX = substitution_box()


class Aes128:
    def __init__(self, key):
        words, power = [list(key[i:i + 4]) for i in range(0, 16, 4)], 1
        for i in range(4, 44):
            word = words[-1]
            if i % 4 == 0:
                word = [BOX[b] for b in word[1:] + word[:1]]
                word[0] ^= power
                power = double(power)
            words.append([a ^ b for a, b in zip(words[-4], word)])
        self.keys = [sum(words[i:i + 4], []) for i in range(0, 44, 4)]

    def block(self, data):
        state = [a ^ b for a, b in zip(data, self.keys[0])]
        for turn, key in enumerate(self.keys[1:], 1):
            state = [BOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if turn < 10:
                for c in range(0, 16, 4):
                    a = state[c:c + 4]
                    every = a[0] ^ a[1] ^ a[2] ^ a[3]
                    state[c:c + 4] = [a[r] ^ every ^ double(a[r] ^ a[(r + 1) % 4]) for r in range(4)]
            state = [a ^ b for a, b in zip(state, key)]
        return bytes(state)

    def seal(self, nonce, visible, content):
        """GCM (NIST SP 800-38D)."""
        def counter(n):
            return self.block(nonce + n.to_bytes(4, "big"))

        stream = b"".join(counter(2 + i) for i in range((len(content) + 15) // 16))
        sealed = bytes(a ^ b for a, b in zip(content, stream))
        factor, total = int.from_bytes(self.block(bytes(16)), "big"), 0
        parts = b"".join(part + bytes(-len(part) % 16) for part in (visible, sealed))
        parts += pack(">QQ", 8 * len(visible), 8 * len(sealed))
        for i in range(0, len(parts), 16):
            total, x, value = 0, factor, total ^ int.from_bytes(parts[i:i + 16], "big")
            for bit in range(127, -1, -1):
                total ^= x if value >> bit & 1 else 0
                x = x >> 1 ^ (0xE1 << 120 if x & 1 else 0)
        return sealed + bytes(a ^ b for a, b in zip(total.to_bytes(16, "big"), counter(1)))


def expand(secret, label, size):
    info = pack(">HB", size, 6 + len(label)) + b"tls13 " + label.encode() + b"\0"
    return hmac.digest(secret, info + b"\1", sha256)[:size]


def keys(version, first_id, server=False):
    """`first_id` is the destination of the first packet of the client."""
    first = hmac.digest(bytes.fromhex(SALTS[version]), first_id, sha256)
    secret, prefix = expand(first, "server in" if server else "client in", 32), "quicv2 " if version == V2 else "quic "
    return [expand(secret, prefix + name, size) for name, size in (("key", 16), ("iv", 12), ("hp", 16))]


def varint(value, size=None):
    size = size or next(s for s in (1, 2, 4, 8) if value < 1 << 8 * s - 2)
    return (value | {1: 0, 2: 1, 4: 2, 8: 3}[size] << 8 * size - 2).to_bytes(size, "big")


def packet(content, target, source=b"", version=V1, number=0, digits=1, token=b"", first_id=None, server=False,
           kind="initial", size=0):
    """A long packet. `size` is the least length, `first_id` differs after the server chose an ID."""
    first = 0xC0 | KINDS[version].index(kind) << 4 | digits - 1
    head = pack(">BI", first, version) + bytes([len(target)]) + target + bytes([len(source)]) + source
    if kind == "initial":
        head += varint(len(token)) + token
    content += bytes(max(0, size - len(head) - 2 - digits - len(content) - 16))
    head += varint(digits + len(content) + 16, 2) + number.to_bytes(digits, "big")
    key, nonce, protect = keys(version, first_id or target, server)
    nonce = bytes(a ^ b for a, b in zip(nonce, number.to_bytes(12, "big")))
    data = bytearray(head + Aes128(key).seal(nonce, head, content))
    at = len(head) - digits
    mask = Aes128(protect).block(data[at + 4:at + 20])
    data[0] ^= mask[0] & 0x0F
    for i in range(digits):
        data[at + i] ^= mask[1 + i]
    return bytes(data)


def retry(first_id, source, token, version=V1):
    """The server asks for a new start with `source` as the destination."""
    first = 0xCF | KINDS[version].index("retry") << 4
    data = pack(">BIB", first, version, 0) + bytes([len(source)]) + source + token
    key, nonce = map(bytes.fromhex, RETRY[version])
    return data + Aes128(key).seal(nonce, bytes([len(first_id)]) + first_id + data, b"")


def crypto(offset, data):
    return b"\x06" + varint(offset) + varint(len(data)) + data


def ack(largest=0):
    return b"\x02" + varint(largest) + bytes(3)


def extension(kind, data):
    return pack(">HH", kind, len(data)) + data


def message(kind, middle, extensions):
    body = pack(">H", 0x0303) + bytes(range(32)) + b"\0" + middle + pack(">H", len(extensions)) + extensions
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def client_hello(name, padding=0, hidden=False, share=32):
    """`hidden` adds an Encrypted Client Hello, `share` is the length of the key."""
    host = pack(">BH", 0, len(name)) + name.encode()
    key = pack(">HH", 0x001D if share == 32 else 0x11EC, share) + b"\xA5" * share
    extensions = extension(0x2B, b"\x02\x03\x04") + extension(0x33, pack(">H", len(key)) + key)
    extensions += extension(0x10, b"\x00\x03\x02h3") + extension(0x39, b"\x01\x04\x80\x00\x75\x30")
    if hidden:
        extensions += extension(0xFE0D, pack(">BHHBH", 0, 1, 1, 7, 32) + b"\x5A" * 32 + pack(">H", 64) + b"\xC3" * 64)
    if name:
        extensions += extension(0, pack(">H", len(host)) + host)
    if padding:
        extensions += extension(0x15, bytes(padding))
    return message(1, pack(">HH", 2, 0x1301) + b"\x01\0", extensions)


def server_hello():
    key = pack(">HH", 0x1D, 32) + b"\xC3" * 32
    return message(2, pack(">HB", 0x1301, 0), extension(0x33, key) + extension(0x2B, pack(">H", 0x0304)))


# The examples of RFC 9001 and RFC 9369, appendix A.
EXAMPLE_ID, EXAMPLE_SERVER_ID = bytes.fromhex("8394c8f03e515708"), bytes.fromhex("f067a5502a4262b5")
EXAMPLE_HELLO = bytes.fromhex(
    "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c0000041301"
    "1302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007"
    "000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f5"
    "0f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00"
    "024001003900320408ffffffffffffffff05048000ffff07048000ffff080110010480007530090110"
    "0f088394c8f03e51570806048000ffff")
EXAMPLE_ANSWER = bytes.fromhex(
    "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a12"
    "00130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a00"
    "2b00020304")


# SHA-256 of the packets as printed in the RFCs: client, server and Retry.
PRINTED = {V1: ("73fa0210cb4a5a17dc10b9dc98e5cc359ba1c20fe7c0e93a9e1dcb473c37e097",
                "44ede2b08034f8a36d9670009be588c83f5a66d4753004531750d15915dc374d",
                "9a3d44b1db010ec6e0871c9f62b0e069ece62edafe3780bc6ea19de064fa8b24"),
           V2: ("b0b766fe7e762577072d3365cc4f9635809210cba301a67f8457f5e6fdac5c68",
                "4a22b27286360c96fd0f78b29fdebf4e468c96ad6692a89a29114351eb02ab1b",
                "7d23655b995a0fb9307280bbfff459f1c837535a2d2d8a923c5fad6a464f2fcd")}


def examples(version):
    """The packets in the RFC, byte for byte."""
    client = packet(EXAMPLE_HELLO, EXAMPLE_ID, version=version, number=2, digits=4, size=1200)
    server = packet(EXAMPLE_ANSWER, b"", EXAMPLE_SERVER_ID, version, 1, 2, first_id=EXAMPLE_ID, server=True)
    found = client, server, retry(EXAMPLE_ID, EXAMPLE_SERVER_ID, b"token", version)
    assert tuple(sha256(data).hexdigest() for data in found) == PRINTED[version]
    return found
