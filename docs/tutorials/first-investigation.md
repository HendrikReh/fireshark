# Investigate a connection reset

Which name did the client send, and did the connection complete?
Use the [nine-frame sample](../../fixtures/smoke/apple-history.pcapng).
It is synthetic and needs no recording privileges or network access.

On the [Mac viewer](../../apps/Fireshark/README.md#inspect-a-capture),
choose **Try Sample** and select frames by number in the packet list.
For the CLI, run the commands below from the repository root with
[the checkout tools](../development/contributing.md#clone-and-build).

## Identify the process

Search for `helper` in the viewer or run the first command. You should
see frames 3, 5 and 6. The second command selects the effective app.

```sh docs-check
cargo run --locked -p fireshark-cli -- search fixtures/smoke/apple-history.pcapng --text helper
cargo run --locked -p fireshark-cli -- history fixtures/smoke/apple-history.pcapng --app Trace --role effective --json
```

In the one matching connection, `process` names **TraceHelper** and
`effective_process` names **TraceClient**. The helper acted for the
client. The app label **Trace** comes from the recorded path. Leave
frame 4 separate because that interface observation lacks a process.

## Read the handshake

Select frame 5 and expand **TLS ClientHello**, or read the CLI detail.

```sh docs-check
cargo run --locked -p fireshark-cli -- detail fixtures/smoke/apple-history.pcapng 5
```

Find `example.com` in the server name field. Two earlier DNS answers
associate different names with `198.51.100.20`. The ClientHello shows
which name the client actually sent. It cannot establish a completed
request or tell you what data the application exchanged.

## Check the outcome

Inspect the TCP flags in frame 6. A reset ends the observed connection.
The history result reports `reset_observed`. Record the file, frames
3, 5 and 6, the visible name and the reset. The cause remains unknown.

Next, [hand off this case](../guides/case-handoff.md) or
[compare two recordings](../guides/analysis.md#see-what-changed-between-two-recordings).
For attribution limits see [process history](../guides/analysis.md#investigate-a-process-on-macos).
