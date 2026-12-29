"""Generate quic.pcapng and quic-rfc9369.pcapng. No real traffic is used."""
from pathlib import Path

import packets
import quic
from blocks import interface, packet, section
from packets import CLIENT
from quic import V1, V2, ack, client_hello, crypto, server_hello

SERVER = ("198.51.100.30", 443)
PING = b"\x01"
marks = {}


def ident(port, which=0):
    """Connection IDs differ, so that the keys do."""
    return bytes([port & 0xFF, which]) * 4


def client(port, *parts, cut=None, damage=False):
    """One datagram with one or more packets."""
    data = bytearray(b"".join(parts))
    if damage:
        data[600] ^= 1
    if cut:
        marks[len(packets.frames)] = cut
    packets.udp((CLIENT, port), SERVER, bytes(data))


def server(port, *parts):
    packets.udp(SERVER, (CLIENT, port), b"".join(parts))


def first(port, content, number=0, which=0, **options):
    return quic.packet(content, ident(port, which), number=number, **{"size": 1200, **options})


def halves(name):
    """A key that is safe from quantum computers makes the hello too large for one packet."""
    hello = client_hello(name, share=1216)
    return crypto(0, hello[:1100]), crypto(1100, hello[1100:])


def save(name):
    data = section() + interface(1, "en0")
    for i, (at, frame) in enumerate(packets.frames):
        data += packet(0, frame[:marks.get(i)], at * 1000, length=len(frame))
    Path(__file__).with_name(name).write_bytes(data)
    packets.frames.clear()


# The examples of the RFCs, with the answers of the server. Both have the same IDs,
# which TShark would take for one connection.
for version, name in ((V2, "quic-rfc9369.pcapng"), (V1, None)):
    for send, data in zip((client, server), quic.examples(version)):
        send(50000, data)
    if name:
        save(name)

# A whole connection. The server chooses the ID e0..., and the keys stay the same.
for port, version, name in ((50001, V1, "one.example"), (50002, V2, "two.example")):
    chosen, known = bytes.fromhex("e0e1e2e3e4e5e6e7"), {"first_id": ident(port), "version": version}
    client(port, first(port, crypto(0, client_hello(name)), version=version))
    server(port, quic.packet(ack() + crypto(0, server_hello()), b"", chosen, server=True, **known),
           quic.packet(bytes(700), b"", chosen, server=True, kind="handshake", **known))
    client(port, quic.packet(ack(), chosen, number=1, size=1200, **known))
    client(port, quic.packet(bytes(40), chosen, kind="handshake", **known))

# Two datagrams. The first has its parts out of order, as Chrome sends them.
hello = client_hello("split.example", share=1216)
client(50003, first(50003, crypto(700, hello[700:1000]) + PING + bytes(9) + crypto(0, hello[:300]) + PING
                    + crypto(300, hello[300:700]) + bytes(3) + ack(), digits=2))
client(50003, first(50003, crypto(1000, hello[1000:]), 1, digits=3))

# The second half arrives first.
start, end = halves("reordered.example")
client(50004, first(50004, end, 1))
client(50004, first(50004, start))

# The server asks for a new start with a Retry packet, after half of a hello.
start, end = halves("retry.example")
client(50005, first(50005, start))
server(50005, quic.retry(ident(50005), ident(50005, 1), b"token"))
client(50005, first(50005, start, 1, 1, token=b"token"))
client(50005, first(50005, end, 2, 1, token=b"token"))

# The second half goes to the ID that the server chose, with the first keys.
start, end = halves("moved.example")
client(50006, first(50006, start))
server(50006, quic.packet(ack(), b"", ident(50006, 2), first_id=ident(50006), server=True))
client(50006, first(50006, end, 1, 2, first_id=ident(50006)))

# More packets in one datagram: early data, and both halves of a hello.
client(50007, first(50007, crypto(0, client_hello("early.example")), size=0),
       quic.packet(bytes(600), ident(50007), kind="0-rtt"))
hello = client_hello("together.example")
client(50008, first(50008, crypto(0, hello[:90]), size=0), first(50008, crypto(90, hello[90:]), 1, size=900))

# Two connections from one port, told apart by the ID of the client.
left, right = halves("left.example"), halves("right.example")
for number, parts in enumerate(zip(left, right)):
    for which, part in enumerate(parts):
        client(50009, first(50009, part, number, which, source=bytes([which]) * 4))

# A new connection must not take the old one's data.
client(50010, first(50010, halves("old.example")[0]))
for number, part in enumerate(reversed(halves("new.example"))):
    client(50010, first(50010, part, number, 1))

# The client sends its hello again.
for number in range(2):
    client(50011, first(50011, crypto(0, client_hello("again.example")), number))

# Nothing can be read: damaged, cut by the recording, or half of it missing.
client(50012, first(50012, crypto(0, client_hello("damaged.example"))), damage=True)
client(50013, first(50013, crypto(0, client_hello("cut.example"))), cut=300)
client(50014, first(50014, halves("missing.example")[0]))

# An Encrypted Client Hello with a cover name, and a hello without a name.
client(50015, first(50015, crypto(0, client_hello("cover.example", hidden=True))))
client(50016, first(50016, crypto(0, client_hello(""))))

save("quic.pcapng")
