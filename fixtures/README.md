# Fixture Inventory

These examples cover the basic decode path. See the [test guide](../docs/stakeholders/tester.md#current-metrics) to list all tracked inputs and the [smoke provenance](smoke/PROVENANCE.md) for recording sources and generation commands.

## `smoke/`

- `minimal.pcap`
  One Ethernet/IPv4/TCP frame wrapped in legacy pcap format. Used for file-reader and pipeline smoke tests.
- `minimal.pcapng`
  The same Ethernet/IPv4/TCP frame wrapped in pcapng format. Used to verify pcapng ingestion.

## `bytes/`

- `ethernet_ipv4_tcp.bin`
  Ethernet + IPv4 + TCP header bytes for the baseline transport decode tests.
- `ethernet_ipv4_udp.bin`
  Ethernet + IPv4 + UDP header bytes for UDP port extraction tests.
- `ethernet_arp.bin`
  Ethernet + ARP request bytes for ARP layer detection tests.
- `ethernet_ipv6_icmp.bin`
  Ethernet + IPv6 + ICMPv6 echo-request bytes for IPv6 and ICMP layer detection tests.

## Origin

Prefer synthetic fixtures with deterministic expected output. The [DNS example](smoke/build_dns.py) generates valid and damaged responses for field tests. Keep imported captures identifiable and document their licenses in the provenance file.
