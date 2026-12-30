# Cost of observing DNS over TCP

The new decoder reads question and answer data for segments that previously
ended at TCP. Across 21 alternating pairs the median throughput change on
that workload was −66.74%. The other four workloads retained their allocation
counts and requested sizes. The results describe synthetic packets in memory.
They do not estimate whole-recording import time or stream reassembly.

| Workload | Baseline Mpps | Current Mpps | Paired change (middle 50%) | Allocation calls per round | Requested bytes per round |
|---|---:|---:|---|---:|---:|
| Plain | 12.130 | 12.148 | −1.28% (−1.81% to +2.85%) | 6 | 2,304 |
| UDP DNS | 4.024 | 3.957 | −1.20% (−6.03% to +0.18%) | 17 | 1,991 |
| HTTP | 2.872 | 2.904 | +0.43% (−0.68% to +1.41%) | 8 | 862 |
| TCP DNS | 10.737 | 3.598 | −66.74% (−67.36% to −65.72%) | 4 → 17 | 1,536 → 1,997 |
| Mixed | 4.681 | 4.628 | −0.97% (−2.68% to +0.09%) | 46 | 6,855 |

Mpps means millions of packets per second. Each TCP DNS round decodes the
[query](../../fixtures/bytes/ethernet_ipv4_tcp_dns.bin) and
[reply](../../fixtures/bytes/ethernet_ipv4_tcp_dns_response.bin) once each.
Decoding the DNS fields, including the answer name and address, adds
13 allocation calls and 461 requested bytes per pair. The UDP DNS
round uses the same number of allocations. No stream buffer is added.
For the observed results and unsupported cases see
[DNS over TCP in one segment](../guides/dns-tcp.md).

## Reproduce the comparison

Use the [same runner](../../crates/fireshark-dissectors/examples/dispatch_cost.rs)
and both TCP DNS fixtures on the baseline at `7c94beb` and the candidate.
Copy those three files into a separate baseline checkout. Follow the
[dispatch procedure](dispatch.md#reproduction) with each release binary.
Run the baseline first in odd pairs and the candidate first in even pairs.
Each mix times about 400,000 packets after warm-up. Measure allocation calls
in a separate round. The table shows median throughput for each build
and the median and quartiles of the 21 ratios of baseline to candidate
elapsed time minus one.

The [samples](dns-tcp.json) include exact packet counts, elapsed nanoseconds,
context switches and hashes. The host was an Apple M4 Pro running macOS
27.3 with Rust 1.100.1. Concurrent work and power state were uncontrolled.
This is a local comparison on one machine. Measure representative captures
before drawing conclusions about larger workloads.
