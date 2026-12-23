"""Generate the synthetic Linux cooked capture fixtures from project test bytes."""
from struct import pack

from build_apple import BYTES, HERE, interface, packet, section
from build_wifi import AP, CLIENT, SERVER, snap, wifi

ETHERNET, LOOPBACK, NO_HEADER = 1, 772, 65534
TO_US, BROADCAST, MULTICAST, FROM_US = 0, 1, 2, 4
IPV4, ARP, IPV6, LLC = 0x0800, 0x0806, 0x86DD, 4


def sll(direction, protocol, payload, source=CLIENT, device=ETHERNET):
    return pack("!HHH8sH", direction, device, len(source), source, protocol) + payload


def sll2(direction, protocol, payload, index, source=CLIENT, device=ETHERNET):
    return pack("!HHIHBB8s", protocol, 0, index, device, direction, len(source), source) + payload


def body(name):
    return (BYTES / name).read_bytes()[14:]


tcp, dns = body("ethernet_ipv4_tcp.bin"), body("ethernet_ipv4_udp_dns.bin")
icmp6, arp = body("ethernet_ipv6_icmp.bin"), body("ethernet_arp.bin")
bridge = bytes.fromhex("42420300000000") + bytes(31)

frames = [
    (0, sll(FROM_US, IPV4, tcp)),
    (0, sll(TO_US, IPV6, icmp6, SERVER)),
    (0, sll(BROADCAST, ARP, arp)),
    (0, sll(TO_US, IPV4, dns, bytes(6), LOOPBACK)),
    (0, sll(MULTICAST, LLC, bridge, AP)),
    (0, sll(FROM_US, IPV4, tcp, b"", NO_HEADER)),
    # The same packet on a container's interface and on the physical one
    (1, sll2(TO_US, IPV4, tcp, 7)),
    (1, sll2(FROM_US, IPV4, tcp, 2)),
    (1, sll2(BROADCAST, ARP, arp, 2)),
    (1, sll2(MULTICAST, IPV6, icmp6, 2, SERVER)),
    (2, wifi(2, 0, 1, AP, CLIENT, SERVER, tail=snap(IPV4, tcp))),
    # A header cut short
    (0, sll(FROM_US, IPV4, b"")[:10]),
]

if __name__ == "__main__":
    trace = section() + interface(113, "any") + interface(276, "any") + interface(105, "wlan1")
    for tick, (index, data) in enumerate(frames, 1):
        trace += packet(index, data, tick)
    (HERE / "linux-cooked.pcapng").write_bytes(trace)

    # tcpdump writes classic pcap files.
    classic = pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 276)
    for tick, (_, data) in enumerate((f for f in frames if f[0] == 1), 1):
        classic += pack("<IIII", tick, 0, len(data), len(data)) + data
    (HERE / "linux-sll2.pcap").write_bytes(classic)
