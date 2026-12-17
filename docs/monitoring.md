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

## Flow history

Add a `flows` object to the grant to retain TCP and UDP metadata. Both limits are required. For example, use `"flows":{"max_bytes":67108864,"max_age_secs":86400}`. Read a page with `fireshark monitor flows grant.json --limit 50` or MCP `monitor_flows`. Pass `next_before` as `--before` or `before` for older entries. Treat process paths, addresses and report labels as sensitive, untrusted metadata.

Flow-only workers write no packet file, payload, decoded HTTP header or DNS text. Each row aggregates observed endpoints, first and last frame, packet times, directional wire totals and observed TCP flags. A row is a time sample, so multiple rows can belong to one connection. Interface, section, native flow ID, process references and matched report all participate in grouping. Batches flush within about five seconds under normal load, at 256 keys, at a backwards or >60 s source-clock discontinuity and at clean shutdown. Missing direction stays unknown. Plain libpcap frames generally lack Apple process metadata.

Limits apply to the retained SQLite database in 4096-byte pages. A transient rollback journal can require additional free space during a transaction. The policy is fixed per database. Use 64 KiB–1 TiB and 1–31536000 seconds. Age is measured from batch commit on the monitor clock. Expiry runs during monitoring, on final flush and when querying history. While the worker is stopped, files remain on disk until accessed. Use a protected volume for metadata.

### Optional attribution comparison

The optional `flows.reports` field names an absolute path to a local JSON array (up to 1 MiB and 1024 reports). A synthetic example matching the helper in `apple-history.pcapng` follows.

```json
[{"section":0,"interface":0,"protocol":6,"source":"192.0.2.10:49152","destination":"198.51.100.20:443","start_ns":3000000000,"end_ns":4000000000,"process_pid":52,"app_id":"org.example.Trace"}]
```

The example models the distinction between Apple's [source process](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken) and [source application](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceappaudittoken). Reports are supplied observations, with no token validation or automatic installation. The matcher requires one report on the same section, interface and bidirectional tuple within an inclusive packet-clock interval of at most 60 seconds. Multiple matches are ambiguous. A matching PID alone cannot establish identity. Report-only evidence never fills a missing packet role.

The fixture compares a helper and effective application with a VPN copy on another interface and a clock jump. Its coverage cannot establish a live improvement. A [Network Extension filter provider](https://developer.apple.com/documentation/networkextension/nefilterdataprovider) has deployment and sandbox constraints and participates in the traffic decision path. Keep it outside the default collector pending measured benefits from an authorized deployment.
