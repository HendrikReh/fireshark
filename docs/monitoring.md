# Monitoring on Apple silicon

**Live recording is experimental.** On an M4 Pro Mac mini, recordings of loopback traffic and of ten minutes of Wi-Fi matched `tcpdump`, and counting packets on Wi-Fi for eight hours lost none. Sleep and wake, rates above about 0.7 Gbit/s and other Macs have not been tested. Don't rely on it as your only record of an incident.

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

While a monitor runs, its status can be slightly out of date. The worker saves changed counters four times a second at first. In longer runs it saves them less often, to write less to disk: about every second after two minutes, and every five seconds after about eight minutes. `elapsed_ms` is the running time when the counters were saved. The final status after a stop is always complete.

Replay ends at EOF by default. For pacing, set either `delay_ms` from 0–1000 or `rate_mbps` from 1–100000 in the replay source. The latter schedules frames by original length against elapsed time from reader startup. The paced reader excludes frames due or observed at the grant deadline or later. Final drain can finish after the deadline. Optional `idle_secs` pauses after EOF within the duration limit. See [offline measurements](benchmarks/monitor.md). A start returns once the worker owns the directory and opens the source. It can finish before the next status query. Stop targets that worker generation. A missing worker with a running checkpoint is reported as interrupted. The last checkpoint may omit recent frames. The default retains only state and counts. Use 1–86400 seconds, a snapshot of 64–65535 bytes, 1–1024 queued frames and an optional positive packet limit.

Rate-paced replay groups up to 32 frames for decoding. Packet recording starts with groups of up to 64 while the reader can decode them. After handing a group to the worker it uses 32 until the reader completes a group itself. The reader flushes a partial group before sleeping or when the last input slot is used. Each frame uses one configured slot through the end of decoding, including frames waiting in a partial group. On a full queue the reader can wait for space until 1 ms after the frame's scheduled time. Later deadlines stay fixed. A timeout counts as `queue_loss`. Unpaced and fixed-delay files still drop immediately when full. A live source waits instead. When recording a file without rate pacing, the decoder can drain up to 15 additional queued frames after a short frame before checking for a checkpoint. It takes them in order and stops after a larger frame or an error.

When all older groups have finished and at least one slot is spare, the reader can decode an admitted group itself. The reader tries the decoder lock once. It hands off the group if a checkpoint owns the decoder or if flow observation could flush to disk. At 4 ms of reader lateness, it leaves decoding to the worker until lateness falls below 1 ms. Periodic flow commits and status file I/O release the decoder lock. An older queued group still has to finish before the reader can help. These thresholds select which thread does the work. They add no queue space or time to a frame’s admission deadline. See the [offline scheduler study](benchmarks/monitor-load.md) and [recording latency comparison](benchmarks/monitor-latency.md).

For rate-paced files, final status includes `pacing.scheduled_ns` (nominal wire time), `pacing.delivery_ns` (reader elapsed time excluding setup, idle and final drain) and `pacing.recovered` (frames admitted after waiting for space). Compare delivery time, loss and total `elapsed_ms` together. See the [paired replay study](benchmarks/monitor-pacing.md) for measurements and limitations.

The [stall measurements](benchmarks/monitor-stalls.md) use additional fields in the final `pacing` object. The duration fields report nanoseconds. Each maximum can come from a different group. Older workers omit these fields. A zero value when reading an older status can mean the measurement was unavailable.

| Field | Meaning |
|---|---|
| `inline_frames` | Frames decoded by the paced reader. Included in `processed`. |
| `expired_on_arrival` | Full-queue drops already at or past the admission deadline before waiting. Included in `queue_loss`. |
| `profile` | Optional `replay-profile` measurements of elapsed and thread CPU time for `reading`, `inline`, `worker` and `checkpoint`. `phases` separates decoder holds, periodic flow writes, final drain, flow syncs and status I/O. See the [diagnostic method](benchmarks/monitor-sync.md#diagnostic-timing). |
| `cpu_at_max_decode_ns` | CPU time of the thread processing the slowest group. Available with the `replay-profile` feature when the thread clock succeeds. |
| `max_reader_lag_ns` | Lateness against the wire schedule before attempting queue admission. Includes earlier stalls. |
| `max_wake_lag_ns` | Lateness when returning from a pacing sleep. |
| `max_queue_ns` | Time from handing off a group to starting its decode. Groups decoded on the reader have no handoff. |
| `max_decode_ns` | Processing time for a group on either thread, including flow observation and handoff to the writer. |
| `max_checkpoint_ns` | Time the decoder spent servicing one periodic checkpoint. |
| `checkpoint_drops` | Input drops observed during checkpoints. These are already included in `queue_loss`. |

The MCP server accepts `--monitor-grant grant.json` at startup. The operator fixes the policy. Clients can request one start with `start_monitor`, inspect `monitor_status` and request `stop_monitor`. A worker continues after the launching process exits until its own stop condition. Operators can always inspect and stop it locally.

## Capture boundary

A live source requires a named macOS interface and a nonempty BPF expression in the grant plus explicit `--allow-live` on the CLI start or MCP server. The sibling `fireshark-collector` executable alone opens libpcap, with promiscuous mode disabled. It requires existing access and refuses root and set-ID execution. Fireshark does not install a privileged service or change device permissions. The helper exits on supervisor pipe closure. Supported link types include Ethernet, raw IP and BSD null/loopback. Live recording is experimental.

macOS delivers live packets in bursts, up to a quarter of a second apart. When the input queue is full, Fireshark waits and macOS holds new packets in its capture buffer. If that buffer overflows, `kernel.dropped` counts the lost packets and `queue_loss` stays zero, so check both. Up to v1.0.2, live recording discarded the rest of a burst that did not fit the queue and counted it in `queue_loss`. In those versions, set `queue_capacity` to 1024 to lose fewer packets.

Inspect received, processed, queue_loss, decode_failures and truncated separately. After a successful stop, received equals processed plus queue_loss. Truncation includes short input snapshots. Kernel statistics are null on replay or if unavailable. [libpcap counter meanings](https://www.tcpdump.org/manpages/pcap_stats.3pcap.html) vary by platform and can include packets outside the filter. Avoid adding these to application losses.

## Flow history

History is off by default. Choose and back up the [storage key](guides/operations.md#protected-storage)
before adding a `flows` object to retain encrypted TCP and UDP metadata.
Supply `max_bytes`. Omitting `max_age_secs` selects 30 days. Packet storage
still requires its own policy, key, limits and permission.

For a legacy plaintext history database, keep the old reader on a protected
volume until that history expires. Use a new directory for new recordings.
There is no automatic conversion or plaintext fallback.

For example, use `"flows":{"max_bytes":67108864,"max_age_secs":86400}`. Read a page with `fireshark monitor flows grant.json --limit 50` or MCP `monitor_flows`. Pass `next_before` as `--before` or `before` for older entries. Treat process paths, addresses and report labels as sensitive, untrusted metadata.

Flow-only workers write no packet file, payload, decoded HTTP header or DNS text. Each row aggregates observed endpoints, first and last frame, packet times, directional wire totals and observed TCP flags. A row is a time sample, so multiple rows can belong to one connection. Interface, section, native flow ID, process references and matched report all participate in grouping. Batches flush within about five seconds under normal load, at 256 keys, at a backwards or >60 s source-clock discontinuity and at clean shutdown. Missing direction stays unknown. Plain libpcap frames generally lack Apple process metadata.

Limits apply to the retained SQLite database in 4096-byte pages. A transient rollback journal can require additional free space during a transaction. The policy is fixed per database. Use 64 KiB–1 TiB and 1–31536000 seconds. Age is measured from batch commit on the monitor clock. Expiry runs during monitoring, on final flush and when querying history. While the worker is stopped, files remain on disk until accessed. Use a protected volume for metadata.

### Optional attribution comparison

The optional `flows.reports` field names an absolute path to a local JSON array (up to 1 MiB and 1024 reports). A synthetic example matching the helper in `apple-history.pcapng` follows.

```json
[{"section":0,"interface":0,"protocol":6,"source":"192.0.2.10:49152","destination":"198.51.100.20:443","start_ns":3000000000,"end_ns":4000000000,"process_pid":52,"app_id":"org.example.Trace"}]
```

The example models the distinction between Apple's [source process](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken) and [source application](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceappaudittoken). Reports are supplied observations, with no token validation or automatic installation. The matcher requires one report on the same section, interface and bidirectional tuple within an inclusive packet-clock interval of at most 60 seconds. Multiple matches are ambiguous. A matching PID alone cannot establish identity. Report-only evidence never fills a missing packet role.

The fixture compares a helper and effective application with a VPN copy on another interface and a clock jump. Its coverage cannot establish a live improvement. A [Network Extension filter provider](https://developer.apple.com/documentation/networkextension/nefilterdataprovider) has deployment and sandbox constraints and participates in the traffic decision path. Keep it outside the default collector pending measured benefits from an authorized deployment.

## Encrypted packet history

Generate a new key with `fireshark monitor keygen /absolute/private/recording.key`. Keep this 32-byte owner-only file outside the worker directory. Back it up separately. A lost key prevents recovery. Add a `packets` object independently of `flows`.

```json
{
  "key_file": "/absolute/private/recording.key",
  "max_bytes": 67108864,
  "max_age_secs": 3600,
  "segment_bytes": 1048576,
  "rotate_secs": 10,
  "export_path": "/absolute/private/incident.pcapng"
}
```

Packet recording requires `fireshark monitor start grant.json --allow-packets` or the equivalent flag on the MCP server. The server requires an additional `--allow-export` to write plaintext. The output path must be new and outside the worker directory. Omitting `export_path` disables export. Use a private parent directory.

A section rotates on an interface change, time or size. Set the duration between one second and the smaller of one hour or the retention period. The size must fit the snapshot plus 512 bytes and be at most 4 MiB or one quarter of the byte budget, whichever is smaller. Sections wait in memory until rotation or a clean stop. A crash can lose the current batch. Restart with the same limits and key to query committed history.

Each section uses AES-256-GCM with a fresh random 96-bit nonce from the system random generator. The worker authenticates the run ID, timestamps and frame count as additional data. Window queries show a stored SHA-256 over nonce, ciphertext and tag. Export checks the digest and [authenticates each section](https://docs.rs/ring/latest/ring/aead/struct.LessSafeKey.html) before publishing the file. The SQLite index exposes timing, lengths, run IDs and counts. Keep the directory protected. A local operator can delete or roll back the store, so retain the export digest separately for evidence handling.

### Incident intervals

1. Read `fireshark monitor window grant.json` or `packet_window`. Continue with `--after` or `after` from `next_after`. Use the actual segments. The first and last times alone cannot prove continuous coverage.
2. Select inclusive Unix milliseconds on the monitor's receipt clock. The worker timestamps receipt before the input queue. Exported packet timestamps still come from the capture. Run `fireshark monitor pin grant.json --start-ms START --end-ms END` or `pin_incident`. This preserves whole intersecting segments, including future arrivals through the end time, across restarts. Already expired data cannot be recovered. Check the window again after rotation or stop.
3. Run `fireshark monitor export grant.json --start-ms START --end-ms END` or `export_incident`. The output is plaintext pcapng plus a JSON receipt containing its SHA-256. It includes all packets in matching pinned segments, which can extend beyond the selected times. Exports preserve captured bytes, wire lengths, packet times at nanosecond precision and interface link types. They reconstruct sections and omit original producer options and process tables. Preserve the original source separately.

Pins consume the existing budget indefinitely. Each replacement and its required evictions commit together. A failed replacement leaves previous records intact. When all space is pinned, new records can be dropped. The recorder receives batches on a separate thread. The 16 MiB batch budget allows 128 slots, including up to 126 waiting jobs and a batch on each thread. The writer can return up to 16 cleared batches from these slots for reuse. The decoder checks for a returned buffer before allocating a new batch. A slot reserves at most 128 KiB for recording fields and packed captured bytes. On Apple silicon a fresh batch of 682 single-interface frames of 64 bytes reserves 60,056 bytes. The queue stores section and interface details once per run of matching frames. Mixed traffic can grow the payload and interface buffers within the same slot limit. Shared metadata, in-flight work and SQLite use additional memory. Final status reports `writer_batches`, `largest_batch_frames` and `largest_batch_bytes`. The [recording profile and paired replay trials](benchmarks/monitor-writer.md) show how workload affects total footprint.

The [concurrent recording measurements](benchmarks/monitor-storage.md) compare one and four offline workers. On the bundled Unix SQLite backend, the packet writer can combine adjacent writes using up to 124 KiB for the rollback journal and 124 KiB for the database during commit. These buffers are separate from the writer queue. Pending bytes are written before each original sync. The [large-frame burst tests](benchmarks/monitor-bursts.md) measure footprint and separate input drops from writer drops. Older databases, pinning and the encrypted segment format remain compatible.

During rotation the writer can seal large sections on a helper thread while SQLite makes room in the same transaction. The helper uses the existing section buffer. The writer can reserve an empty row while sealing and fills it with authenticated bytes before commit. Preparation failure rolls back the reservation and any eviction. It retains the original commit and sync boundaries. See the [rotation and checkpoint measurements](benchmarks/monitor-sync.md).

With the optional `replay-profile` feature, the final `packets.writer_profile` reports sampled queue depth, full sends, drain time and stage timings for encoding, encryption, eviction and SQLite I/O. The `reserve` field measures allocation of incremental blobs and `seal_wait` measures the time the writer waits for the helper. The [combined CPU and storage trials](benchmarks/monitor-concurrency.md) compare these times with queue saturation and footprint. See the [stage definitions](benchmarks/monitor-pressure.md#writer-timing) and [overlap measurements](benchmarks/monitor-sync.md#where-the-writer-spent-time).

The writer publishes the first writer loss interval synchronously. On repeated losses a helper can replace `packet-gaps.json` while the writer prepares the next section. Only one report can be pending. A window query can briefly see the previous snapshot. The writer waits for publication before the next gap, checkpoint, packet commit or final drain. A publication error stops recording and rolls back any pending section replacement. The history still holds the latest 32 gaps.

In a profiled run, `gap_report` measures submission or synchronous publication and `gap_wait` measures how long the writer spends collecting replies. Add these times to measure the writer's direct cost. `gap_publish` measures the file operation on whichever thread performs it and can overlap other work. See the [loss reporting measurements](benchmarks/monitor-gaps.md#diagnostic-timing).

For sustained recording, `packets.writer_profile.timeline` retains up to 40 samples of queue depth, discarded buffers, memory and cumulative commit and sync times. The [sustained overload study](benchmarks/monitor-overload.md) explains how to compare fill, rotation and drain. Window queries use incremental reads of each segment’s stored digest. Packet clients check the persisted auto-vacuum setting to avoid a redundant header write. Window queries release their SQLite snapshot before reading the independently published gap file. Expiry can still delete rows. Packet database retries retain the two-second sleep budget, with at most 5 ms per client attempt and 10 ms per recorder attempt.

The [window and storage study](benchmarks/monitor-window.md) covers simultaneous recorders, scheduled queries and variable disk pressure. With `replay-profile`, `window.lock_wait_ns` reports busy-handler sleep time for the query. The packet writer reports `lock_wait` and per-call sync counts in `journal_latency.counts` and `database_latency.counts`.

The final stop drains the writer queue. Input `queue_loss` counts frames discarded before decoding. Recording `writer_queue_loss` is part of `packets.storage_loss`. A successful stop should satisfy `received = queue_loss + processed` and `processed = stored_frames + storage_loss`. Stored frames can subsequently expire. Check `packets.storage_loss` and the last 32 observed gaps for pressure, missing packet time, clock or worker stalls and queue or kernel drops. A gap reflects a sampling interval. Absence of reported gaps offers no guarantee that every packet was observed. A full volume can prevent even status updates. An interrupted worker requires inspection.
