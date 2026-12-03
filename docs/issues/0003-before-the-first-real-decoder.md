# Before the first real protocol decoder lands

Status: Open — follow-up. None of these can bite today: no decoder is registered in the
production build, so every `ext*` stats field stays `0`. They were found in the reviews
of the decoder registry (C1) and the plain source on `ecapture tcp` (B5), and deferred
as one bundle. Fix them, or decide against each explicitly, in the change that adds the
first decoder (Redis RESP, Postgres wire, ...). Related: README "Protocols" and "Adding a
protocol decoder"; `0002-plaintext-socket-probe.md` "Follow-ups".

## SniffMore bytes are dropped unaccounted at eviction

**Symptom.** A connection a decoder answered `SniffMore` for holds the buffered chunks.
If it is evicted idle, or the capture stops, before detection decides, those chunks
vanish without a `resyncDrops` increment, although they are counted that way when
detection decides on a later chunk. **Where.** `internal/adapter/order.go` `finishConn`
has no `protoUnknown` case and just sets `c.buf = nil`; `dropSniffBuf`
(`internal/adapter/decoder.go`) is called only from `HandleChunk`'s detection-success
branch (`internal/adapter/chunk.go`). **Suggested fix.** Call `a.dropSniffBuf(c)` for a
`protoUnknown` connection before `finishConn` (or from `flushExt`), and add a test that
evicts a SniffMore connection.

## `Feed`'s data retention contract is unstated

**Symptom.** `Sniff`'s doc says it must not retain `firstWrite`, but `ConnDecoder.Feed`
says nothing, so a decoder author cannot know whether `data` may be kept past the call.
Both callers hand fresh slices today (the base64 decode in `handleEvent`, the sniffed
concatenation), so retaining it happens to be safe. **Where.** `ConnDecoder.Feed` doc in
`internal/adapter/decoder.go`. **Suggested fix.** One sentence. "Copy what you need past
the call" keeps the adapter free to reuse buffers later. "data is the decoder's to keep"
then binds every future source to fresh slices.

## No Prev-chain check (lost or duplicate writes) for decoder connections

**Symptom.** On the TLS source a write ecapture reports twice (a uprobe re-fire: new TS,
same bytes) is fed to the decoder twice. A whole write lost between two complete ones is
never reported as a `Resync`. RESP and pgwire carry no sequence numbers, so the decoder
emits a duplicate record or splices across the hole, and no stat moves. **Where.**
`internal/adapter/order.go` `admit` (its re-fire check is HTTP/2-only and needs a
half-frame in `c.buf`, which a decoder connection never has); `align.go`'s whole-write
dedupe is seq-mode HTTP/2 only; `ConnDecoder.Resync` doc in `decoder.go` names the lost
write but not the duplicate. **Suggested fix.** Before the first TLS-source decoder: a
`Prev:`/`Seg:` chain check for decoder connections that calls `Resync` on a gap and
drops an exact repeat of the previous write. At least add the duplicate case to the
`Resync` doc and the README now.

## The idle warning ignores decoder records

**Symptom.** `checkIdle` compares `Stats.Emitted`, which counts HTTP records only. A
capture where every connection belongs to a decoder prints "no requests captured"
every `--idle-warn` although records are flowing. **Where.** `supervise` in
`internal/supervisor/run.go` (`checkIdle`, `st.Emitted != lastIdleEmitted`).
**Suggested fix.** Key the warning on `Emitted + ExtEmitted`.

## Idle flush only runs on the `HandleLine` path

**Symptom.** A decoder's partial request on an idle connection is flushed (`extPartial`)
only when the idle sweep evicts the connection. The sweep (`maybeSweepIdleConns`) runs
only from `HandleLine`, so a caller that drives `HandleChunk` directly never
idle-flushes, and its `extPartial` looks stuck at `0` until it stops. When this was
found, the plain source was such a caller. It now runs on `ecapture tcp` and enters
through `HandleLine` like the TLS source, so today only `tcap-decode --from raw` (offline,
flushed at the end) is affected. **Where.** `internal/adapter/adapter.go` `HandleLine` /
`maybeSweepIdleConns`; `internal/grpcdecode/records.go` (direct `HandleChunk`).
**Suggested fix.** Re-check when the first decoder lands. If another direct
`HandleChunk` caller appears, run the sweep from `HandleChunk` too.

## A `requests`-mode read can create a decoder connection that is never fed

**Symptom.** In `requests` mode (`--port` with `--dst-*`) a read chunk goes down the
write path with its true direction. When a decoder without `WantsRead` takes that
connection, `startExt` counts it in `Stats.ExtConns`, but `handleExtWrite` returns
before `Feed` for every read, so the connection is counted and never fed. **Where.**
`internal/adapter/decoder.go` `startExt` (`ExtConns++`) and `handleExtWrite` (the
`ch.request && ch.Direction == DirRead && !x.wantsRead` early return).
**Suggested fix.** Decide before a decoder is picked for a `requests`-mode read
connection: either such a decoder must not claim it (Sniff/pin skip, or HTTP parsing as
today), or count `ExtConns` only on the first `Feed`.

## `both`-mode reads never reach decoders with real `ecapture tcp` input

**Symptom.** In the adapter's `both` direction a decoder sees only the reads of
connections it owns. The tcp module's connection id carries a direction token
(`tcp:<pid>_<send|recv>_<local>-<remote>`), so one socket's sends and receives arrive
as two connections, and the reads land on one no decoder owns. A request/response
decoder (Postgres `ReadyForQuery`) cannot pair anything. The CLI never selects `both`
(`--port` with `--dst-*` is `requests`), so nothing is lost today. **Where.** The tcp
module's `UUID()` (ecapture fork, `internal/probe/tcp/event.go`); the adapter keys
connections on it (`handleEvent`, `internal/adapter/adapter.go`). **Suggested fix.**
Merge the send and recv ids of one socket (key on pid, local and remote, ignoring the
token), or let a decoder own both connections of a socket (also listed in `0002`
"Follow-ups").

## Mixed jsonl + gor outputs count a decoder record lost although jsonl wrote it

**Symptom.** With two outputs, one `?format=jsonl` and one gor-format, a decoder record
is written to the jsonl output, refused by gor (`sink.ErrUnsupportedRecord`), and then
counted in `extLost` (with a warning), because the fan-out returns the first error.
The stats then under-report what reached the jsonl output. **Where.**
`internal/adapter/decoder.go` `emitExt` (its doc comment states this). **Suggested
fix.** At least one README caveat line under "Protocols". Better: have the fan-out
report per-output results, so a record any output accepted counts as emitted.
