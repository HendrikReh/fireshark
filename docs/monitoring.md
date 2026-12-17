# Monitoring on Apple silicon

Monitoring is opt-in. Save a JSON grant in a trusted, private location. Choose an absolute path for a new worker directory under an existing private parent. An existing worker directory must belong to you with mode 0700. Use a separate directory for each trust boundary.

```json
{
  "directory": "/absolute/private/history",
  "source": {"kind":"replay","path":"/absolute/fireshark/fixtures/smoke/apple-history.pcapng"},
  "duration_secs": 60,
  "snaplen": 256,
  "queue_capacity": 256,
  "max_packets": 10000
}
```

```sh
fireshark monitor start grant.json
fireshark monitor status /absolute/private/history
fireshark monitor stop /absolute/private/history
```

Replay ends at EOF. Set `delay_ms` in the replay source to 0–1000 for paced input. A start returns once the worker owns the directory and opens the source. It can finish before the next status query. Stop targets that worker generation. A missing worker with a running checkpoint is reported as interrupted. The last checkpoint may omit recent frames. The default retains only state and counts. Use 1–86400 seconds, a snapshot of 64–65535 bytes, 1–1024 queued frames and an optional positive packet limit.

The MCP server accepts `--monitor-grant grant.json` at startup. The operator fixes the policy. Clients can request one start with `start_monitor`, inspect `monitor_status` and request `stop_monitor`. A worker continues after the launching process exits until its own stop condition. Operators can always inspect and stop it locally.

## Capture boundary

A live source requires a named macOS interface and a nonempty BPF expression in the grant plus explicit `--allow-live` on the CLI start or MCP server. The sibling `fireshark-collector` executable alone opens libpcap, with promiscuous mode disabled. It requires existing access and refuses root and set-ID execution. Fireshark does not install a privileged service or change device permissions. The helper exits on supervisor pipe closure. Supported link types include Ethernet, raw IP and BSD null/loopback. Live operation remains unverified.

Inspect received, processed, queue_loss, decode_failures and truncated separately. After a successful stop, received equals processed plus queue_loss. Truncation includes short input snapshots. Kernel statistics are null on replay or if unavailable. [libpcap counter meanings](https://www.tcpdump.org/manpages/pcap_stats.3pcap.html) vary by platform and can include packets outside the filter. Avoid adding these to application losses.
