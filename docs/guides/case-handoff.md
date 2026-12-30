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

This command checks consistency. A successful replay alone says nothing
about who published the manifest.
If it fails, preserve both originals. Check the digest, request the correct
pair and consult [supported producer versions](../references/compatibility.md#verify-cases-and-rebuild-indexes).
Keep any fresh analysis in a separate manifest.

## Read an evidence report

Add `--report` to see the observations separately. You can replay a case
without any signing key or signature file.

```bash
cargo run --locked -p fireshark-cli -- case verify fixtures/smoke/apple-history.pcapng "$work/case.json" --report
```

| Question | What to read |
|---|---|
| What did the reader observe? | `source_sha256`, `frame_count` and `report.observed_bytes` describe the supplied capture. `report.source_matches` compares its digest and size with the manifest. |
| Did the investigation reproduce? | `verified: true` means `report.replay` is `reproduced`. Only successful replay returns findings. |
| Who signed the manifest? | `report.signature` is `absent` when you supply no attestation. A valid signature yields a `publisher_key`. Check for `trusted` before relying on its identity. |

A signed manifest can refer to a different file. In that case the signature
can be `trusted` while `verified` is false. Conversely, changing one signature
byte leaves a reproducible case with `verified: true` and an `invalid` signature.
Read both results. See the [versioned contract](../references/compatibility.md#case-reports-and-attestations)
for all outcomes.

## Check a publisher signature

**Publisher.** Review the manifest and verify it against the recording first.
Signing attests to the contents of the manifest. It does not replay the case
or establish how the original recording was collected.

Use an Ed25519 private key in unencrypted PKCS#8 DER format on a protected
signing machine. The following example makes a disposable key with OpenSSL 3
in a separate private folder for the synthetic case only. Never send that
folder, put it in a repository or pass a private key to MCP.

```bash
keys=$(mktemp -d)
(umask 077 && openssl genpkey -algorithm ED25519 -outform DER -out "$keys/test.der")
cargo run --locked -p fireshark-cli -- case sign "$work/case.json" "$work/case.sig.json" --key "$keys/test.der"
```

The command creates a new attestation without overwriting an existing file.
It prints the 64 hexadecimal digits of the public key. Send the capture,
manifest and attestation to the recipient. Distribute the public key through
an independently authenticated channel.

**Recipient.** Set `publisher` to the public key you obtained independently.
Never take the trust key from the delivered attestation. Both the attestation
and key options imply `--report`.

```bash
cargo run --locked -p fireshark-cli -- case verify fixtures/smoke/apple-history.pcapng "$work/case.json" --attestation "$work/case.sig.json" --trusted-key "$publisher"
```

When either option is present the CLI exits successfully only if replay
succeeds **and** the signature matches the pinned key. Without a pin a valid
signature is `untrusted`. With a pin but no attestation it is `absent`.
This lets a recipient require a signature even if someone removes the file.
The verifier never searches for a signature automatically.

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
Export and verification accept `--max-packets`.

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
