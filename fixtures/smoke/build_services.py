"""Write services.pcap: DNS lookups and connections that belong together, and failures."""
import struct
import sys

from packets import (ACK, CLIENT, HTTPS, OTHER, PSH, RESOLVER, RST, SYN, Connection, arp, frames, icmp,
                     lookup, question, udp, wait)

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
