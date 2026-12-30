"""Write the Changes recordings of one Mac, including a short alternate second day."""
from pathlib import Path

import packets
from blocks import interface, packet, process, refs, section
from packets import (ACK, CLIENT, HTTPS, OTHER, PSH, RST, SYN, Connection, lookup, wait)

HERE = Path(__file__).parent
MINUTE = 60_000
LOOPBACK = "127.0.0.1"


class Mac:
    """Collects the packets of one recording with the process that caused each."""

    def __init__(self, day):
        packets.frames.clear()
        packets.clock = 1_800_000_000_000 + day * 24 * 60 * MINUTE
        self.end = packets.clock + 10 * MINUTE
        self.processes = []
        self.refs = []
        self.now = None

    def app(self, name, build=None, helps=None):
        """The packets from here on are from this process, or a helper of it."""
        self.tag()
        self.now = [self.process(name, build), self.process(helps) if helps else None]

    def process(self, name, build=None):
        ident = (name, build)
        if ident not in self.processes:
            self.processes.append(ident)
        return self.processes.index(ident)

    def nobody(self):
        self.tag()
        self.now = [None, None]

    def tag(self):
        self.refs += [self.now] * (len(packets.frames) - len(self.refs))

    def write(self, name):
        self.tag()
        data = section() + interface(1, "en0")
        for index, (app, build) in enumerate(self.processes):
            data += process(100 + index, app, build and build * 16)
        for (at, frame), (app, effective) in zip(packets.frames, self.refs, strict=True):
            outbound = frame[26:30] in (bytes([192, 0, 2, 10]), bytes([127, 0, 0, 1]))
            data += packet(0, frame[:256], at * 1000, refs(app, effective, 2 if outbound else 1),
                           length=len(frame))
        (HERE / name).write_bytes(data)


def visit(port, address, name=None, upload=100, server_port=HTTPS):
    """A TLS connection that works."""
    connection = Connection(port, (address, server_port)).open()
    connection.tls(name)
    connection.send(0, PSH | ACK, b"u" * upload)
    connection.send(1, PSH | ACK, b"d" * 200)
    connection.close()


def refuse(port, address, server_port=HTTPS):
    connection = Connection(port, (address, server_port))
    connection.send(0, SYN)
    connection.next[1] = 0
    connection.send(1, RST | ACK)


def upload(port, address, name, count):
    """`count` packets of 60 kB, as macOS hands them to the network card."""
    connection = Connection(port, (address, HTTPS)).open()
    connection.tls(name)
    for _ in range(count):
        connection.send(0, PSH | ACK, b"u" * 60_000)
    connection.close()


def request(port, address, host, status):
    connection = Connection(port, (address, 80)).open()
    connection.request("/", host)
    connection.respond(status)
    connection.close()


# The first day
mac = Mac(0)
mac.app("mDNSResponder")
lookup(1, "api.chatter.example", "198.51.100.10")
lookup(2, "log.chatter.example", "198.51.100.11")
lookup(3, "sync.notes.example", "198.51.100.20")
lookup(4, "time.local.example", "198.51.100.90")
mac.app("Chatter", "a1")
visit(50001, "198.51.100.10", "api.chatter.example")
visit(50002, "198.51.100.11", "log.chatter.example")
mac.app("Notes Sync")
visit(50003, "198.51.100.20", "sync.notes.example")
mac.app("Weather")
request(50004, "198.51.100.30", "weather.example", "200 OK")
mac.app("Photo Sync", "b1")
upload(50005, "198.51.100.40", "photos.example", 1)
mac.app("apsd")
visit(50006, "198.51.100.50", "push.system.example")
mac.app("Google Chrome He")
visit(50007, "198.51.100.60", "news.example")
mac.app("Late Caller")
visit(50008, "198.51.100.70", "late.example")
mac.app("Old Tool")
visit(50009, "198.51.100.80", "old.example")
mac.nobody()  # as in recordings that started after the connection
visit(50010, "198.51.100.12", "shared.example")
mac.app("Remote Desk")
Connection(50011, (CLIENT, 5900), client=OTHER).open().close()
mac.app("Chatter", "a1")
wait(mac.end - packets.clock)
visit(50012, "198.51.100.10", "api.chatter.example")
mac.write("changes-before.pcapng")

# The next day. Chatter was updated.
mac = Mac(1)
mac.app("mDNSResponder")
lookup(1, "api.chatter.example", "198.51.100.10")
for ident in (2, 3):
    lookup(ident, "sync.notes.example", code=3)
lookup(4, "time.local.example", code=2)
mac.app("Chatter", "a2")
visit(50001, "198.51.100.10", "api.chatter.example")
visit(50002, "198.51.100.13", "eu7.api.chatter.example")  # its main domain is known
visit(50003, "198.51.100.12", "shared.example")  # known without an app
for port in (50004, 50005):
    visit(port, "203.0.113.5", f"in{port}.metrics.co.uk")
visit(50006, "203.0.113.6", server_port=9000)  # sends no name
for port in (50007, 50008, 50009):
    refuse(port, "198.51.100.11")  # its name is known from the first day
request(50010, "198.51.100.10", "ping.chatter.example", "204 No Content")
mac.app("Weather")
request(50011, "198.51.100.30", "weather.example", "503 Service Unavailable")
mac.app("Photo Sync", "b1")
upload(50012, "198.51.100.40", "photos.example", 90)
mac.app("nsurlsessiond")
visit(50013, "198.51.100.51", "updates.vendor.example")
mac.app("com.apple.WebKit", helps="Chatter")
visit(50014, "203.0.113.7", "embedded.example")
mac.app("Google Chrome He")
visit(50015, "203.0.113.8", "shop.example")
mac.app("Newcomer")
visit(50016, "203.0.113.9", "newcomer.example")
mac.app("Remote Desk")
Connection(50017, (CLIENT, 5900), client="192.0.2.77").open().close()
mac.app("Local Server")
Connection(50018, (LOOPBACK, 8080), client=LOOPBACK).open().close()
mac.app("Late Caller")
wait(mac.end - packets.clock)
Connection(50019, ("198.51.100.70", HTTPS)).send(0, SYN)  # the recording ends here
mac.write("changes-after.pcapng")

# A short second day. All three pending attempts fall within the last five seconds.
mac = Mac(1)
mac.app("Chatter", "a1")
for port in (50001, 50002, 50003):
    Connection(port, ("198.51.100.11", HTTPS)).send(0, SYN)
refuse(50004, "198.51.100.11")
# A different server refuses one connection but then works.
refuse(50005, "198.51.100.10")
visit(50006, "198.51.100.10", "api.chatter.example")
mac.write("changes-mixed.pcapng")
