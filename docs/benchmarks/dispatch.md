# Decoder cost of ordered application dispatch

The DNS and HTTP pilot preserved allocation counts and requested sizes on all
four workloads. Wall-clock throughput remains **inconclusive** under heavy
concurrent load. Repeat this comparison on a quiet machine before expanding
the detector lists.

## Workload

The [single-threaded example](../../crates/fireshark-dissectors/examples/dispatch_cost.rs)
decodes and drops Ethernet packets in memory with `decode_packet`. Each
round visits the same synthetic fixtures in the same order. The plain mix
exercises empty payloads and an unrecognized UDP payload. The mixed round
interleaves TCP, a DNS query, an HTTP GET, QUIC, UDP, a DNS response, a TLS
ClientHello and non-QUIC UDP. The test excludes capture I/O, stream tracking,
filtering, presentation and cross-packet reassembly.

| Mix | Frames per round | Timed packets per invocation | Allocation calls per round, both | Requested bytes per round, both |
|---|---:|---:|---:|---:|
| Plain | 3 | 399,999 | 6 | 2,304 |
| DNS query and response | 2 | 400,000 | 17 | 1,991 |
| HTTP GET | 1 | 400,000 | 8 | 862 |
| Mixed | 8 | 400,000 | 46 | 6,855 |

Each mix warms up for 10% of the timed rounds, rounded down. The example
counts one additional round separately, including zeroed allocations and
the requested new size of each reallocation. Counting is disabled during
timing. Both binaries retain the allocator wrapper. The first series also
measured process RSS with macOS `/usr/bin/time -l`. Both peaked at 1,998,848
bytes.

## Results

The [raw samples and SHA-256 digests](dispatch-m4-pro.json) compare
`f0d7a65` with the ordered dispatcher in this change. Each series has 21
pairs. The table shows median millions of packets per second, nearest-rank
p95 elapsed nanoseconds per packet and the median paired throughput change
with its middle 50% range. Each pair compares equal packet counts, so the
change is baseline elapsed time divided by candidate elapsed time minus one.
The median of these changes can differ from a ratio of independent medians.

| Series | Mix | Base Mpps | Pilot Mpps | Base p95 ns | Pilot p95 ns | Paired change (quartiles) |
|---:|---|---:|---:|---:|---:|---:|
| 1 | Plain | 6.957 | 7.949 | 404 | 578 | −3.9% (−24.2%, +72.5%) |
| 1 | DNS | 1.103 | 0.838 | 2,776 | 2,287 | −1.7% (−18.7%, +20.3%) |
| 1 | HTTP | 0.682 | 0.465 | 3,411 | 3,444 | −12.2% (−38.2%, +28.0%) |
| 1 | Mixed | 0.936 | 0.987 | 2,188 | 2,390 | −10.1% (−47.8%, +19.2%) |
| 2 | Plain | 7.778 | 7.377 | 741 | 635 | +2.7% (−43.7%, +43.3%) |
| 2 | DNS | 0.537 | 0.521 | 2,867 | 3,984 | −5.9% (−24.5%, +5.1%) |
| 2 | HTTP | 0.386 | 0.327 | 4,327 | 4,602 | −13.2% (−33.4%, +9.5%) |
| 2 | Mixed | 0.560 | 0.523 | 2,937 | 2,799 | +8.5% (−12.6%, +23.0%) |
| 3 | HTTP only | 1.106 | 1.057 | 2,590 | 2,038 | +18.7% (−2.4%, +72.6%) |
| 4 | Plain | 8.380 | 9.031 | 148 | 186 | +1.2% (−15.2%, +11.5%) |
| 4 | DNS | 3.150 | 2.947 | 433 | 418 | −5.9% (−14.6%, +3.8%) |
| 4 | HTTP | 2.172 | 2.010 | 546 | 569 | −6.5% (−11.5%, +2.7%) |
| 4 | Mixed | 3.492 | 3.514 | 398 | 365 | +4.8% (−5.7%, +16.8%) |

Series 2 recorded 1,280 to 3,814 involuntary context switches per process.
User plus system CPU time for the entire invocation, including warm-up and
all four mixes, changed by a paired median of +0.13% (quartiles −4.17% to
+4.06%). This aggregate can mask a change in one detector.

Series 1 and 2 showed a median HTTP slowdown above 10%. To isolate HTTP
cost, series 3 repeated 21 pairs with `if name != "http" { return; }` added
at the start of `sample` in both builds. Here the wall-clock direction
reversed. The median paired CPU time change was −0.72% (quartiles −3.18%
to +3.14%). These runs cannot establish a repeatable HTTP regression or
rule one out.

Series 4 repeated the full comparison after the two workspace builds
finished. Other workloads were still active, with 203 to 1,558 involuntary
context switches per invocation. The median paired CPU time change was
+3.34% (quartiles −1.83% to +5.64%). DNS and HTTP both warrant follow-up.
Each workload's middle 50% of throughput changes included gains and losses.

## Reproduction

Use the original example from `7c94beb` to reproduce these four workloads.
The [later TCP DNS comparison](dns-tcp.md) adds a fifth workload.
Build the same example on each revision. Copy the example alone into the
baseline checkout. Save each binary before the next build and alternate
their order, starting with the baseline on odd pairs. Use the same profile,
toolchain and hardware throughout.

```sh
cargo build --locked --offline --release -p fireshark-dissectors --example dispatch_cost
"${CARGO_TARGET_DIR:-target}/release/examples/dispatch_cost"
```

The example emits one CSV row per mix. For CPU time and involuntary context
switches, take the difference in `getrusage(RUSAGE_CHILDREN)` before and
after each completed child. Sample arrays in the results follow pair order.
The fixture digest concatenates the `fixtures/bytes/ethernet_ipv4_*.bin`
files with suffixes `tcp`, `udp`, `udp_not_quic`, `udp_dns`,
`udp_dns_response`, `tcp_http_get`, `udp_quic`, `tcp_tls_client_hello` in
that order.

This run used native arm64 Rust 1.100.1 on a 64 GiB M4 Pro running macOS
27.3 with an external OWC Envoy Ultra volume and about 318 GiB free at
the start. Power mode, thermal state and cache state were uncontrolled.
The base 16 GiB Mac remains unmeasured.
