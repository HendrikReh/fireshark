# Export and verify an offline case

Use the [sample investigation](../tutorials/first-investigation.md) to
practice sharing a result. Run these commands from the repository root
with the [checkout tools](../development/contributing.md#clone-and-build).
No recording privileges or external services are needed.

## Prepare the handoff

Keep the original capture unchanged. Create a private directory for the
manifest and select TCP port 443 traffic for review.

```bash
work=$(mktemp -d)
cargo run --locked -p fireshark-cli -- case export fixtures/smoke/apple-history.pcapng "$work/case.json" --profile security --filter 'tcp and port 443'
```

Send the unchanged source file and the manifest through a trusted channel
to an authorized recipient. A filter marks matching frames but leaves
every packet in the original file. The audit examines the entire capture.
Manifests omit packet bytes but can expose addresses, filenames, process
metadata and filters. Keep analyst notes separate, keyed by source digest
and frame number or finding ID.

## Verify as the recipient

In the same shell, run the command below. For a received case, substitute
the paths to your copies. Expect `"verified":true`, nine frames and the
source SHA-256.

```bash
cargo run --locked -p fireshark-cli -- case verify fixtures/smoke/apple-history.pcapng "$work/case.json"
```

Find `incomplete-handshake-1` in the reproduced findings. Its evidence
points to frames 3, 5 and 6 from [the investigation](../tutorials/first-investigation.md#check-the-outcome).
The capture lacks a SYN+ACK on that stream. That alone cannot tell you
whether a reply was lost during collection.

Verification checks consistency, with no signature or proof of authorship.
If it fails, preserve both originals. Check the digest, request the correct
pair and consult [supported producer versions](../references/compatibility.md#verify-cases-and-rebuild-indexes).
Keep any fresh analysis in a separate manifest.

## Replay a released case

To try verification without writing a file, replay the synthetic QUIC case
exported by v1.0.3. The JSON result should report `"verified":true` for 37 frames.

```sh docs-check
cargo run --locked -p fireshark-cli -- case verify fixtures/smoke/quic.pcapng fixtures/smoke/quic-v1.0.3.json
```

## Interpret the manifest

Export refuses to overwrite an existing path. The default profile runs all
native rules. Choose `security`, `quality` or `dns` to narrow the audit.
The independent display filter marks `matches_filter` in the frame map.
Both commands accept `--max-packets`.

The JSON manifest records the SHA-256 digest of the original file, its size,
schema, tool and rule versions, executed rules, queries, source coordinates,
stream membership and findings. An undecodable record retains its frame
number and error with a null packet index. The map flags truncation and
retains decode issues. When present, pcapng capture filters retain their
original encoding byte and data. Packet, interface and OS drop reports may
overlap. A null `drop_reports` means loss is unknown.

Fireshark exports schema 2. Verification replays the producer's rules
and rejects unknown versions. Schema 2 records interface names, link types and Apple packet metadata.
Fireshark verifies schema 1 Ethernet cases using the original capture-wide
stream IDs and the UDP decoder that preceded QUIC support. Current analysis
keeps streams separate by section and interface and checks QUIC long headers.
Schema 2 cases that recorded Wi-Fi, PPP or Linux cooked frames as unsupported are replayed
without them. It still checks the source hash, packet and stream mappings, query results
and findings. New metadata cannot be verified against a case that omitted it.

A renamed copy can verify because the digest identifies the source.
See the [MCP tools](../references/mcp-server.md#offline-cases) for session-based handoff.
