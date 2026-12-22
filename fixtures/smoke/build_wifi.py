"""Generate the synthetic Wi-Fi and PPP fixture from project test bytes."""
from pathlib import Path
from struct import pack
from zlib import crc32

from build_apple import BYTES, HERE, interface, packet, section

AP = bytes.fromhex("020000000001")
CLIENT = bytes.fromhex("020000000002")
SERVER = bytes.fromhex("020000000003")
PEER = bytes.fromhex("020000000004")
EVERYONE = b"\xff" * 6

FCS, PADDED, BAD_FCS = 0x10, 0x20, 0x40
MORE_FRAGMENTS, RETRY, PROTECTED = 0x04, 0x08, 0x40


def radiotap(frame, flags=0):
    """TSFT, flags and a second presence word, so readers must honor alignment."""
    if flags & FCS:
        fcs = crc32(frame) ^ (0xFFFFFFFF if flags & BAD_FCS else 0)
        frame += pack("<I", fcs)
    if flags & PADDED:
        # Drivers align the body after a 26-byte QoS header. The FCS excludes this.
        frame = frame[:26] + bytes(2) + frame[26:]
    present = pack("<II", 1 << 31 | 3, 0)
    fields = bytes(4) + pack("<Q", 1) + bytes([flags])
    return pack("<BBH", 0, 0, 4 + len(present) + len(fields)) + present + fields + frame


def wifi(kind, subtype, flags, *addresses, sequence=0x10, tail=b""):
    head = bytes([subtype << 4 | kind << 2, flags, 0, 0])
    if kind == 1:
        return head + b"".join(addresses)
    return head + b"".join(addresses[:3]) + pack("<H", sequence) + b"".join(addresses[3:]) + tail


def snap(ether_type, payload):
    return bytes.fromhex("aaaa03000000") + pack("!H", ether_type) + payload


def subframe(destination, source, payload):
    data = destination + source + pack("!H", len(payload)) + payload
    return data + bytes(-len(data) % 4)


ip = (BYTES / "ethernet_ipv4_tcp.bin").read_bytes()[14:]
dns = (BYTES / "ethernet_ipv4_udp_dns.bin").read_bytes()[14:]
arp = (BYTES / "arp_reply.bin").read_bytes()[14:]
v6 = (BYTES / "ethernet_ipv6_icmp.bin").read_bytes()[14:]
beacon = bytes(8) + pack("<HH", 100, 1) + b"\x00\x04Test"

RADIOTAP, WIFI, PPP, HDLC = range(4)
frames = [
    # 1-2: a beacon, then a padded QoS frame to the access point
    (RADIOTAP, radiotap(wifi(0, 8, 0, EVERYONE, AP, AP, tail=beacon), FCS)),
    (RADIOTAP, radiotap(wifi(2, 8, 1, AP, CLIENT, SERVER, tail=bytes(2) + snap(0x800, ip)), FCS | PADDED)),
    # 3: from the access point, a retry without a frame check sequence
    (RADIOTAP, radiotap(wifi(2, 0, 2 | RETRY, CLIENT, AP, SERVER, tail=snap(0x86DD, v6)))),
    # 4-5: encrypted data, then an acknowledgment that names only its receiver
    (RADIOTAP, radiotap(wifi(2, 8, 1 | PROTECTED, AP, CLIENT, SERVER, tail=bytes(2) + snap(0x800, ip)), FCS)),
    (RADIOTAP, radiotap(wifi(1, 13, 0, CLIENT), FCS)),
    # 6-7: a damaged frame, then the first fragment of a data frame
    (RADIOTAP, radiotap(wifi(2, 0, 1, AP, CLIENT, SERVER, tail=snap(0x800, ip)), FCS | BAD_FCS)),
    (RADIOTAP, radiotap(wifi(2, 0, 1 | MORE_FRAGMENTS, AP, CLIENT, SERVER, tail=snap(0x800, ip[:32])), FCS)),
    # 8: a Radiotap header that ends early
    (RADIOTAP, radiotap(b"")[:12]),
    # 9-10: two aggregated frames, then ARP between access points with four addresses
    (WIFI, wifi(2, 8, 1, AP, CLIENT, AP, tail=b"\x80\x00"
                + subframe(SERVER, CLIENT, snap(0x800, dns)) + subframe(PEER, CLIENT, snap(0x800, ip)))),
    (WIFI, wifi(2, 0, 3, AP, PEER, SERVER, CLIENT, tail=snap(0x806, arp))),
    # 11-14: PPP with full and compressed headers, link control, then HDLC framing
    (PPP, b"\xff\x03\x00\x21" + ip),
    (PPP, b"\x57" + v6),
    (PPP, bytes.fromhex("ff03c02109010008") + bytes(4)),
    (HDLC, b"\xff\x03\x00\x21" + dns),
]
trace = (section() + interface(127, "wlan0mon") + interface(105, "wlan1")
         + interface(9, "ppp0") + interface(50, "serial0"))
for tick, (index, data) in enumerate(frames, 1):
    trace += packet(index, data, tick)
(HERE / "wifi-ppp.pcapng").write_bytes(trace)
