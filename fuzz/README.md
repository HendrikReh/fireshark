# fireshark-fuzz

Standalone `cargo-fuzz` workspace for exercising the fireshark parser stack with arbitrary input.

This directory is intentionally separate from the main workspace in the repository root. Normal commands such as `cargo test --workspace` and `cargo clippy --workspace` stay focused on the publishable crates under `crates/`, while fuzzing remains opt-in and can use the nightly toolchain and `cargo-fuzz` without affecting the default developer loop.

## Scheduled regression replay

The [weekly job](../.github/workflows/robustness.yml) runs on Mondays at
04:27 UTC or on manual dispatch. The pull request suite separately exercises the
[frame and cursor invariants](../crates/fireshark-backend/tests/invariants.rs).
Use stable Rust and Python 3.11 or later from the repository root.

```sh
python3 -B scripts/test_robustness.py
python3 -B scripts/robustness.py
```

The [manifest](Cargo.toml) lists the owner and reviewed input files for each
binary under `package.metadata.robustness`. The locked standalone workspace
builds into `target/robustness`. Each binary receives only named synthetic
files, once each, with seed 24301. The limits are five seconds per input,
15 seconds per target, ten minutes to build and 20 minutes for the whole job.
This tests known inputs. It does not measure coverage or mutate a corpus.

The Actions summary records the compiler, target, owning component, corpus
digest and status. **Passed** requires a successful exit and confirmation
for every input. **Failed** records a nonzero exit or timeout. **Skipped**
means execution was unavailable or incomplete, including a missing mapping,
fixture or binary. Either failed or skipped makes the job fail. Reproduce
the results at the same commit using the commands above.

The packet seeds use handcrafted Ethernet bytes. The capture seeds use the
synthetic [minimal, reused TCP and DNS over TCP recordings](../fixtures/smoke/PROVENANCE.md).
The [QUIC seed](regressions/quic-hello.bin) uses the harness's choice, packet
number and length bytes, followed by one CRYPTO frame carrying the handcrafted
[TLS hello](../fixtures/bytes/ethernet_ipv4_tcp_tls_client_hello.bin) without
the Ethernet, IP, TCP or TLS record headers. The report tests check this layout.

Keep regression inputs in Git. Review them for privacy and record their
provenance before adding them to the manifest. Use only synthetic examples
and add a focused test in the owning crate. The workflow never uploads capture
bytes or reads a developer's local fuzz corpus.

## Prerequisites for interactive fuzzing

- Rust nightly toolchain
- `cargo-fuzz`

Install them once:

```bash
rustup toolchain install nightly
cargo +nightly install cargo-fuzz
```

## Layout

- `Cargo.toml` - standalone fuzz workspace and target definitions
- `fuzz_targets/fuzz_decode_packet.rs` - fuzzes `fireshark_dissectors::decode_packet`
- `fuzz_targets/fuzz_capture_reader.rs` - fuzzes `fireshark_file::CaptureReader::open`
- `fuzz_targets/fuzz_quic_hello.rs` - fuzzes the hello of QUIC clients in `fireshark_dissectors::CaptureDecoder`

## Running the Targets

From the repository root:

```bash
cd fuzz
cargo +nightly fuzz run fuzz_decode_packet -- -max_total_time=60
cargo +nightly fuzz run fuzz_capture_reader -- -max_total_time=60
cargo +nightly fuzz run fuzz_quic_hello -- -max_total_time=60
```

What each target does:

- `fuzz_decode_packet` feeds arbitrary bytes into the full dissector entrypoint and asserts that malformed input does not panic.
- `fuzz_capture_reader` writes arbitrary bytes to a temporary file, opens it through the capture reader, and iterates any returned frames without panicking.
- `fuzz_quic_hello` encrypts the input as the first packets of a few QUIC clients. Random bytes would never get past the decryption.

## Crash Artifacts and Regression Tests

When a target crashes, `cargo-fuzz` writes a reproducer under `fuzz/artifacts/<target>/`.

Re-run a saved artifact with:

```bash
cd fuzz
cargo +nightly fuzz run <target> artifacts/<target>/<artifact-file>
```

After reproducing a crash:

1. Reduce the artifact if possible.
2. Derive a reviewed synthetic reproducer and preserve it in `fixtures/bytes/`, `fixtures/smoke/` or `fuzz/regressions/` with provenance.
3. Add a regression test in the relevant crate so the bug stays covered by the normal test suite.

## Notes

- This package is `publish = false`.
- The harness depends on `libfuzzer-sys`, `ring`, `tempfile`, `fireshark-core`, `fireshark-dissectors`, and `fireshark-file`.
- The main workspace root intentionally does not include `fuzz/` as a member.

---

**Version:** 1.0.3 | **Last updated:** 2026-12-26 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
