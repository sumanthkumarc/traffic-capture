# CLI reference

Full reference for `tcap`'s flags, output sinks, the JSONL format, the stats
line, `tcap validate`, and `tcap-decode`. For a quick-start, see the
[README](../../README.md).

## Flags

`tcap --help` (or `-h`) prints the usage and every flag with its default to
stdout and exits `0`. Each flag takes one or two dashes (`-port` or
`--port`). This table matches the flag definitions in
`internal/supervisor/config.go`.

| Flag | Default | Meaning |
|---|---|---|
| `--source` | `tls` | Capture source: `tls` (ecapture gotls, every row below about `--dst-host`/`--elf`/etc. applies) or `plain` (plaintext TCP via `ecapture tcp`, Linux >= 5.5 with BTF; see [Plain source](internals.md#plain-source)). |
| `--dst-host` | (none) | Destination host to capture: `host`, `host:port`, or a URL (scheme/path are stripped, port defaults to 443). TLS source: required unless `--dst-ip` is given. Plain source: outbound capture of the target's requests to it; the port is required (`host:port`), since plaintext services have no default port: without one tcap exits `2`. |
| `--allow-authority` | (none) | **TLS source only. Repeatable.** Also accept requests whose `Host`/`:authority` (port ignored, any case) is this name; it adds to `--dst-host`, which stays accepted. Use it for a shared front door (a gateway or ingress) whose `:authority` differs from the host the app connects to: there every request would otherwise be dropped as `authMismatch`. The value is normalised like `--dst-host` (scheme, path and port stripped, lowercased); duplicates and a value equal to `--dst-host` are ignored. Rejected (exit `2`) with `--source plain`, without `--dst-host` (with `--dst-ip` alone the guard is off), or when the value has no host. The records keep the request's own `Host`. |
| `--dst-ip` | (none) | Static `ip:port` destination (repeatable). Unioned with `--dst-host`'s resolved IPs by the patched ecapture. Plain source: outbound, like `--dst-host`. |
| `--resolve-interval` | `60s` | How often ecapture re-resolves `--dst-host` to IPs (both sources; on the plain source only with `--dst-host`). |
| `--target-pid` | `1` | The app's PID in the shared PID namespace (the default is correct for `kubectl debug --target=<app>`). Applies to every source. |
| `--elf` | `<procfs>/<target-pid>/exe` | **TLS source only.** ELF path ecapture instruments. Rejected with `--source plain` (ecapture tcp hooks the kernel, not a binary). |
| `--port` | (none) | **Plain source only.** Inbound capture: the target app's own listening port. The plain source needs `--port` and/or `--dst-host`/`--dst-ip`; with both, one `ecapture tcp --direction both` captures the inbound requests (received on `--port`) and the outbound requests (sent to the destinations) -- request streams only, no responses; tcap parses both as requests (`direction=requests`). |
| `--plain-hook` | `auto` | **Plain source only** (rejected with `--source tls`, exit `2`). The hook route of `ecapture tcp`, passed as `--hook`: `auto` (fexit where the kernel supports it, else kprobe with a warning), `kprobe` (force the kprobe/kretprobe pair) or `fexit` (force fentry/fexit; ecapture, and so tcap, fails if the kernel cannot load or attach it). Any other value exits `2`. The route in use is `hooks=` on the stats line; see [Hook modes](internals.md#hook-modes). |
| `--cpu-limit` | `0.5` | Self CPU limit, in cores; must be in `(0, 64]`. |
| `--mem-limit` | `512Mi` | Self memory limit (accepts `Ki`/`Mi`/`Gi`/`K`/`M`/`G` suffixes or a plain byte count). |
| `--idle-warn` | `60s` | Warn if no requests have been captured for this long; `0` disables the warning. |
| `--duration` | `0` (until signalled) | Stop automatically after this long. |
| `--ecapture-port` | `9900` | Local port ecapture streams its JSONL events to (both sources; give concurrent sessions in one pod different ports). |
| `--stats-interval` | `10s` | How often the stats line is printed. |
| `--allow-unlimited` | `false` | Continue past a failed safety check (own-cgroup isolation, pod headroom, cgroup self-limiting) instead of refusing. Logs a `WARNING:` and proceeds. **Not for production.** It never overrides the target-cgroup check: if `<cgroupfs><target cgroup>/cgroup.procs` doesn't exist, the run is refused (exit `2`), because ecapture would otherwise disable cgroup filtering and capture every cgroup on the node. |
| `--output` | (none) | **Required, repeatable.** An output sink URL, e.g. `file:///out/cap.gor` or `kafka://broker:9092/topic`; see [Output sinks](#output-sinks). Each record is written to every output. An invalid URL is a flag error (exit `2`) whose message names the sink and the parameter, never a parameter's value. |
| `--format` | `gor` | Record format of every output without its own `?format=`: `gor` (goreplay request records) or `jsonl` (one JSON object per line; see [JSONL output](#jsonl-output-k6-and-general-tooling)). Accepts any registered encoder, the same set as `?format=`; anything else exits `2` with the list. |
| `--jsonl-body` | `auto` | Body rendering of the `jsonl` format: `auto` (a JSON string when the body is valid UTF-8, else base64), `utf8` or `base64`. It has no effect on `gor` outputs. |
| `--strip-header` | (none) | **Repeatable.** Also strip this request header (any case), e.g. `--strip-header x-api-key`. Adds to the default credential-header list, never replaces it; see [Security model](security.md#credential-headers-stripped). A name that is not a valid HTTP header name is a flag error (exit `2`). |
| `--proto` | `auto` | Wire protocol of the captured connections: `auto` (detect per connection), `h1` or `h2` (pin the built-in HTTP/1.1 or HTTP/2 decoder), or a registered decoder's name (pin it); see [Protocols](#protocols). Any other value is a flag error (exit `2`) naming the accepted values. |
| `--allow-stdout-output` | `false` | Permit a stdout output (`--output stdout`), which sends captured request data to the container logs. Check your data-classification policy first. |

## Output sinks

An output is a URL whose scheme selects the sink and whose query parameters
configure it. Every sink also takes `format=gor|jsonl`, which overrides
`--format` for that output, so one run can write the same records in both
formats (outputs fan out: each record goes to every output in turn). `tcap
--help` ends with this list, generated from the sinks' own declarations:

```
Output sinks:
  file:///abs/path.gor[?param=value&...]
      append          1: write the one file at the exact path, truncated first, never rotated (default 0: numbered chunks <stem>_0<ext>, <stem>_1<ext>, ...)
      size-limit      start a new chunk before one would exceed this size, in bytes before compression; KB, MB or GB suffix; 0 = no limit (default 32MB)
      queue-limit     start a new chunk after this many records; 0 = no limit (default 0; gor's is 256)
      flush-interval  how often buffered records are written to the file (default 1s)
  kafka://host:port[,host:port...]/topic[?param=value&...]
      acks           all: every in-sync replica acknowledges (idempotent); local: the leader only (default all) (one of: local, all)
      compression    batch compression (default snappy) (one of: none, snappy, gzip, lz4, zstd)
      tls            1: connect with TLS (default 0)
      ca             PEM CA bundle to verify the brokers with, instead of the system roots (needs tls=1)
      cert           PEM client certificate (needs tls=1 and key)
      key            PEM client private key (needs tls=1 and cert)
      sasl           SASL mechanism (default none); requires tls=1, sasl-user and sasl-password (one of: plain, scram-sha-256, scram-sha-512)
      sasl-user      SASL username (from env TCAP_KAFKA_SASL_USER only)
      sasl-password  SASL password (from env TCAP_KAFKA_SASL_PASSWORD only)
      max-buffered   Write blocks while this many records await acknowledgement; none is dropped (default 10000)
      linger         how long a partition waits for more records before sending a batch; 0 = none (default 50ms)
      batch-bytes    maximum batch size before compression; KB, MB or GB suffix; 512 to 1GB (default 1MB)
  stdout  (only with --allow-stdout-output: records go to the container's logs)
  Every sink takes format=<name>, one of: gor, jsonl (default gor).
```

("default gor" follows `--format`: `tcap --format jsonl --help` shows
`default jsonl`.)

At startup tcap prints one `tcap: output <url>` line per output, the URL
exactly as given. A URL never holds a secret: credentials in it
(`user:pass@host`) and parameters that come only from the environment are
refused.

**file.** `file:///abs/path.gor` writes numbered chunks next to the named
path, the way gor's `--output-file` names them: `cap.gor` becomes
`cap_0.gor`, `cap_1.gor`, ...; `cap.gor.gz` (gzip-compressed, chunk by
chunk) becomes `cap.gor_0.gz`, `cap.gor_1.gz`, .... Numbering continues
after the highest chunk already present, so a restarted capture never
overwrites an earlier one. `append=1` writes the one file at the exact path
instead (truncated first, never rotated). The first chunk is created when
the output is opened, so a bad path fails before capture starts;
directories are not created. A path under `/dev`, `/proc` or `/sys`, or a
target that is not a regular file, is refused.

```sh
./tcap --dst-host api.example.com --output 'file:///data/capture.gor?size-limit=64MB'
```

`tcap validate /data/capture.gor` (the name given to `--output`) reads
every chunk of that output; `tcap validate /data/capture_0.gor` reads just
that chunk.

**kafka.** `kafka://host:port[,host:port...]/topic` produces one message
per record, keyed by the capture's connection (so one connection's
requests stay in order within a partition), with the headers `tcap-format`,
`tcap-source` and `tcap-kind`. Opening the output checks within 10s that a
broker answers (over TLS and SASL when set) and that the topic exists
(topics are never auto-created), so a dead broker, a wrong password or a
missing topic fails the run before capture starts. `sasl=` requires
`tls=1`; the SASL username and password come only from
`TCAP_KAFKA_SASL_USER` and `TCAP_KAFKA_SASL_PASSWORD`. `batch-bytes`
(default 1MB) also caps a single message: a larger record is counted as a
delivery failure (`sinkErrors`), so size it to the brokers'
`max.message.bytes`. When `max-buffered` records await acknowledgement,
writes block (back-pressure) rather than drop; on a stop, records still
buffered are flushed within 10s. Any record not delivered -- left over at
close, or failed earlier -- is counted in `sinkErrors` and makes tcap exit
`1`.

```sh
TCAP_KAFKA_SASL_USER=capture TCAP_KAFKA_SASL_PASSWORD=... \
  ./tcap --source plain --port 6060 \
  --output 'kafka://b-1.example:9096,b-2.example:9096/captured-requests?tls=1&sasl=scram-sha-512'
```

**stdout.** `stdout` writes each record to tcap's standard output, flushed
as it is written, only with `--allow-stdout-output` (see the
[README](../../README.md#usage): in a container this is the log stream).

```sh
./tcap --dst-host api.example.com --allow-stdout-output --format jsonl --output stdout
```

## JSONL output (k6 and general tooling)

`?format=jsonl` (or `--format jsonl` for every output) writes one compact
JSON object per line instead of gor records. Every line starts with the
same envelope, in this order:

| field    | meaning                                                            |
|----------|--------------------------------------------------------------------|
| `ts`     | when the request's first bytes were seen: RFC 3339, UTC, up to nanosecond precision (trailing zeros trimmed) |
| `ts_ns`  | the same instant as Unix nanoseconds                               |
| `id`     | 24-hex record id (the gor record id)                               |
| `kind`   | record kind: `http` today                                          |
| `source` | `tls` or `plain`                                                   |
| `proto`  | wire protocol: `h2` or `h1`                                        |
| `conn`   | the capture's connection key                                       |

An `http` line continues with:

```json
{"ts":"2026-12-01T10:00:00.123456789Z","ts_ns":1796119200123456789,"id":"deadbeef0102030405060708","kind":"http","source":"tls","proto":"h2","conn":"10.0.0.1:5000->10.0.0.2:443","stream":7,"method":"POST","path":"/pkg.Svc/Method","authority":"host:443","headers":[["content-type","application/grpc"],["te","trailers"]],"body":"AAAAAAIIAQ==","body_encoding":"base64","body_len":7,"hdr_unknown":false,"grpc":{"service":"pkg.Svc","method":"Method","encoding":"gzip"}}
```

- `headers`: `[name, value]` pairs in wire order, duplicates kept, names as
  captured (lower-case for h2; HTTP/1.1 keeps the client's case, e.g.
  `Content-Type`). Pseudo-headers and Host are not included (`authority`
  has the `:authority`/Host value); the default credential headers plus any
  `--strip-header`, `content-length` and `transfer-encoding` are never
  captured (see [Security model](security.md#credential-headers-stripped)
  for the exact list). The jsonl encoder also refuses, with an error
  naming the header, a request that still carries one of the default
  credential headers.
- `body` / `body_encoding`: `--jsonl-body auto` (default) writes the body
  as a JSON string (`utf8`) when it is valid UTF-8 text, else as padded
  standard base64 (`base64`). `--jsonl-body utf8` always writes a string
  (invalid bytes become U+FFFD, so binary bodies are damaged);
  `--jsonl-body base64` always writes base64. `body_len` is the raw body
  length.
- `hdr_unknown`: `true` when some header could not be decoded (an HPACK
  reference from before a mid-connection attach) and was left out.
- `grpc`: present only when the content-type begins with `application/grpc`
  (so also `application/grpc+proto` and the grpc-web types);
  `service`/`method` come from the path, `encoding` from `grpc-encoding`
  when present.

Lines of any other record kind carry the envelope followed by a single
`data` field.

Note: `ts_ns` is larger than 2^53, so JavaScript's `JSON.parse` rounds it.
In k6 use `ts` (or `Date.parse(r.ts)`), not `ts_ns`.

### Replaying with k6

Write one file with `file:///data/capture.jsonl?format=jsonl&append=1`
(without `append=1` the file sink writes numbered chunks
`capture_0.jsonl`, `capture_1.jsonl`, ...), then:

```js
import http from 'k6/http';
import encoding from 'k6/encoding';
import { SharedArray } from 'k6/data';

const BASE = __ENV.BASE_URL; // e.g. the target service's scheme://host:port

const reqs = new SharedArray('requests', () =>
  open('./capture.jsonl')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line))
    .filter((r) => r.kind === 'http' && !r.grpc),
);

export default function () {
  const r = reqs[__ITER % reqs.length];
  const body = r.body_encoding === 'base64' ? encoding.b64decode(r.body) : r.body;
  http.request(r.method, BASE + r.path, body, { headers: Object.fromEntries(r.headers) });
}
```

`Object.fromEntries` keeps only the last value of a repeated header; build
the headers object yourself if duplicates matter. Captured requests carry
no credential headers; add the target environment's own credentials in the
script (and re-sign SigV4 requests).

gRPC requests (lines with a `grpc` object) cannot be replayed with
`http.request`: use k6's gRPC client (`k6/net/grpc`) with the service's
`.proto` files, using `grpc.service` and `grpc.method` to pick the call.
The body is the gRPC length-prefixed protobuf frame, not JSON. To turn
captured protobuf bodies into JSON, use `tcap-decode` with the proto files:
it reads gor-format records (`--from records`), so add a second,
gor-format output next to the jsonl one (outputs fan out) and decode that.

## Protocols

tcap decodes HTTP/1.1 and HTTP/2 itself (built in) and can be extended with
registered protocol decoders; `tcap --help` ends with the list this build
has (today none beyond the built-ins). Adding a decoder is a contributor
task; see [AGENTS.md](../../AGENTS.md#adding-a-protocol-decoder).

- **Auto-detection** (`--proto auto`, the default) decides each connection
  from its first captured write: the HTTP/2 preface or a plausible HTTP/2
  frame header means HTTP/2, an HTTP/1.1 request line means HTTP/1.1;
  otherwise each registered decoder is asked in name order, and the first
  that recognises the bytes takes the connection (one that needs more
  bytes to tell gets the next write appended, up to 16KiB). A write nobody
  recognises is dropped and detection retried on the next one. A
  connection keeps the protocol it was given for its lifetime.
- **Pinning** (`--proto h1`, `--proto h2` or `--proto <decoder>`) skips
  detection: every connection is that protocol from its first byte. Pin
  when you know what the target port speaks, for example a plain-source
  capture of a Redis or Postgres port: a connection attached mid-stream is
  handed to the decoder from its first captured byte (to resync on its own
  protocol boundaries) instead of having its writes dropped until one
  happens to look like a known protocol's start, and a payload that
  happens to resemble HTTP is never mistaken for it. A wrong pin is not
  detected by tcap: check the stats line.

Records from a registered decoder flow to the same outputs as HTTP ones.
They are counted only in the `ext*` stats fields, never in `emitted` (see
[The stats line](#the-stats-line)). The `--dst-host` authority guard
(`authMismatch`) does not apply to them: a non-HTTP protocol has no
`Host`/`:authority` to check.

On the plain source, a registered decoder sees only the reads of
connections it owns. ecapture tcp's connection id carries a direction
token (`tcp:<pid>_<send|recv>_<local>-<remote>`), so one socket's writes
and reads arrive as two connections. The adapter's `both` direction
(writes as requests, reads as responses on one connection) therefore
delivers no reads to decoders today. The CLI never selects it: `--port`
with `--dst-*` is `requests`, two request streams. This is a follow-up in
[`docs/issues/0002`](../issues/0002-plaintext-socket-probe.md).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean stop (SIGINT, SIGTERM or SIGHUP, `--duration` elapsed, or cancellation) with every output closed without error, or `--help`/`-h`. |
| `1` | ecapture exited on its own, or never connected within the accept timeout; an output could not be opened (`tcap: open outputs: …`, before any capture starts); the adapter stopped (`adapter exited unexpectedly: …`, e.g. an output's write failed, or `ecapture events lack TS: needs patch 0003` / `ecapture events lack Last/Seg/Prev: needs patch 0004` when the ecapture binary isn't the bundled patched one). On a stop, also: an output's close failed or had not finished within 10s (`tcap: sink close: …`) -- records it had accepted may not have been delivered -- or the adapter was still running 10s after the capture child stopped, so its pending output writes were cancelled (`WARNING: the adapter was still running …`; records may be lost), or the adapter stopped with an error while draining (`tcap: adapter stopped with error: …`, e.g. an output's write failed on a full disk). Records an output accepted but never delivered also make a stop exit `1`, even when every close succeeded: after the outputs are closed, a non-zero `sinkErrors` is reported as `tcap: <n> records were not delivered by the sinks (see sinkErrors)`. For a child failure, the child's name and its last 20 output lines are printed to stderr; an adapter error prints only its own message. |
| `2` | Refused: a flag/config error, a failed safety check without `--allow-unlimited`, a target cgroup that doesn't exist (even with `--allow-unlimited`), or, on the plain source, a kernel without BTF or older than 5.5. |

## The stats line

Every `--stats-interval`, one line is written to stderr, naming the source
and the adapter's direction. Both sources run the same adapter and print
the same fields; the plain source's line is labelled `source=plain
direction=<write|read|requests> hooks=<fexit|kprobe|unknown>`:

```
tcap: stats source=tls direction=write emitted=1234 partial=3 dupFrames=5 hdrGaps=0 authMismatch=0 truncated=1 lost=2 outOfOrder=1 hdrUnknown=7 grpcBadEnv=0 chainBreaks=4 anchors=4 writeDrops=9 holdBreaks=1 held=65536 uncountableTails=0 extRequests=0 extEmitted=0 extPartial=0 extLost=0 foreignConns=0 sinkErrors=0 resyncDrops=0 cpu=12.3% mem=88MiB
```

- `hooks` — plain source only (absent on the TLS source): the hook route
  ecapture tcp attached, `fexit` or `kprobe`, or `unknown` until ecapture
  has logged it (see [Hook modes](internals.md#hook-modes)). On `kprobe`
  some reads can be dropped silently.
- `emitted` — HTTP request records handed to the outputs so far (every
  output accepted them). A registered decoder's records are counted in
  `extEmitted` instead.
- `partial` — requests seen but not emitted (missing method/path, usually
  a mid-stream attach whose headers weren't fully captured).
- `dupFrames` — duplicates dropped: HTTP/2 header frames and, on the TLS
  source, whole writes ecapture reported twice (its uprobe occasionally
  re-fires on the same write) and events delivered twice; DATA frames or
  HTTP/1.1 request chunks elsewhere.
- `hdrGaps` — HTTP/2 header blocks given up on (never captured, or
  arriving too late to decode in stream order); each one restarts that
  connection's HPACK decoder.
- `authMismatch` — requests dropped because their `Host`/`:authority`
  didn't match `--dst-host` or any `--allow-authority` (only checked when
  `--dst-host` is set, on the TLS source; always `0` on the plain source,
  whose destination is filtered in the kernel).
- `truncated` — ecapture events whose declared length exceeded the data
  they carried (counts events, not requests); the request they belong to
  is dropped, never emitted with a cut-off body. In practice an oversized
  write shows up as `outOfOrder`/`lost` instead, because ecapture splits
  it into 16KiB chunks.
- `lost` — requests seen (or known to exist from their stream id) but
  dropped because some of their bytes were missing: never emitted with a
  possibly wrong body. Includes HTTP/2 streams given up on (`hdrGaps`),
  streams evicted by the per-connection cap, requests in flight when
  ecapture reported lost perf samples or when the capture stopped,
  requests whose header block failed to decode, requests whose body
  didn't match their own `content-length`, HTTP/2 requests without a
  `content-length` whose body came from more than one DATA write (it
  can't be checked for a missing frame; gRPC requests are checked a
  different way instead -- see `grpcBadEnv`), and gRPC requests whose body
  failed that check. On the HTTP/2 plain source it also includes reads
  (more rarely sends) ecapture tcp dropped silently; on HTTP/1.1 they show
  up only as `resyncDrops`, and only when the bytes after them fail to
  parse (see [Evicted in-flight calls](internals.md#evicted-in-flight-calls)).
- `outOfOrder` — requests dropped because ecapture delivered their bytes
  out of kernel-timestamp order (a large write's chunks separated by other
  writes, a write overtaken by a later one while the frame it continues
  waited, or a stream's DATA frames out of order), which would otherwise
  have spliced the wrong bytes into them. Non-zero means the capture is
  CPU-starved (see `--cpu-limit`): `--perf-reorder` only re-sequences
  events within a 10ms window. Needs the bundled ecapture's patch 0003
  (event timestamps).
- `hdrUnknown` — emitted records that left out at least one header field
  the HPACK decoder couldn't resolve (after a mid-connection attach or an
  `hdrGaps` reset). A subset of `emitted`. These records may lack e.g.
  `Content-Type` or `Host`; whether to drop them or default those headers
  on replay is up to you.
- `grpcBadEnv` — gRPC requests (`content-type: application/grpc*`, which
  never sends `Content-Length`) dropped because their body didn't parse as
  consecutive gRPC message envelopes consuming it exactly. A subset of
  `lost`.
- `chainBreaks`, `anchors`, `writeDrops` — **HTTP/2 only** (both sources:
  ecapture's `Last:`/`Seg:`/`Prev:` fields). How often a connection's
  write sequence broke (a chunk missing, a write whose predecessor was
  dropped, a held write that waited too long, ...), how often it
  re-aligned on a write that is exactly whole frames (together with the
  write after it), and how many hooked writes were dropped unparsed (see
  [Data integrity under CPU pressure](internals.md#data-integrity-under-cpu-pressure)).
  These count writes, not requests: the requests involved are in
  `lost`/`outOfOrder`.
- `holdBreaks`, `held` — **HTTP/2 only** (both sources: ecapture's
  `Last:`/`Seg:`/`Prev:` fields). The reorder buffer: chain breaks because
  a held write waited longer than the hold timeout or a hold limit was
  reached (a subset of `chainBreaks`; the requests in flight count as
  `outOfOrder`), and the most bytes held at once across all connections
  (peak, bytes). See [Hold limits](#hold-limits) below.
- `uncountableTails` — **HTTP/2 only** (both sources: ecapture's
  `Last:`/`Seg:`/`Prev:` fields). Finished connections on which a write
  that may have carried a request was dropped after the last request
  header block that was parsed. A request whose header block was in such
  a write leaves no trace (no later stream id skips it), so it is in no
  counter: with `uncountableTails > 0` the counters can add up to less
  than the requests sent. That shortfall is inherent, not a bug. It
  should be `0` at the end of a normal run; it can over-report (the
  dropped write may have carried only body data, already counted).
- `extRequests`, `extEmitted`, `extPartial`, `extLost` — connections
  handled by a registered protocol decoder (see [Protocols](#protocols)),
  summed over those connections from the decoders' own counters: requests
  whose start the decoder saw, records it emitted, requests still
  incomplete when their connection went away (idle eviction or
  shutdown), and requests in flight when bytes were lost or arrived out
  of order. All `0` unless such a decoder is registered and took a
  connection.
- `foreignConns` — connections to the ecapture listener closed because
  they weren't held by the child tcap itself started (verified via procfs
  on Linux; not checked, and always `0`, elsewhere). The debug container
  shares its network namespace with the target pod, so another process
  there could otherwise connect to this loopback port.
- `sinkErrors` — records the outputs accepted whose delivery later
  failed, summed over every output: the kafka sink counts records the
  brokers never acknowledged (it logs the first failure once, never a
  credential, and only counts the rest). The file and stdout sinks write
  synchronously, so their errors stop the adapter instead and they add
  `0` here. The count is final only once the outputs are closed (the last
  stats line, printed after shutdown); non-zero then makes the run exit
  `1`. Records still unflushed at close are counted here and also named
  in the `tcap: sink close:` error; they are the same records, not
  additional ones.
- `resyncDrops` — buffered bytes the adapter dropped unparsed to resync
  onto a request or frame boundary: bytes that do not start an HTTP/1.1
  request or a plausible HTTP/2 frame, a malformed or over-long HTTP/1.1
  request, or a connection's first bytes when no protocol could be
  detected in them. Typical causes are a mid-stream attach and a hole in
  the captured byte stream. Counts drops, not requests: on HTTP/2 the
  requests involved are also in `lost`/`outOfOrder`; on HTTP/1.1 this is
  the only signal of such a hole (see
  [Evicted in-flight calls](internals.md#evicted-in-flight-calls)).
- `cpu`/`mem` — this process's own cgroup CPU% (over the stats interval)
  and memory (MiB). Shown as `cpu=? mem=?` if cgroup usage can't be read.

Each HTTP request the client sent on a captured connection is normally
counted once, in `emitted`, `partial`, `authMismatch`, `lost` or
`outOfOrder`. Exceptions: HTTP/2 requests cancelled with `RST_STREAM`,
HTTP/1.1 bytes dropped while resyncing onto a request boundary, and the
uncountable tails above (`uncountableTails`), aren't counted in any of
them.

Registered decoders have their own, separate identity: `extEmitted +
extPartial + extLost == extRequests`. Bytes a decoder discards while
resyncing onto a protocol boundary belong to no request it saw the start
of, so they are in none of them.

## Hold limits

The TLS source's reorder buffer (HTTP/2 with the bundled ecapture's
`Prev:` field, see
[Data integrity under CPU pressure](internals.md#data-integrity-under-cpu-pressure))
holds a write that arrives before the write it follows. Its limits are
set on the adapter (`adapter.Config`; there are no flags for them), with
these defaults:

| limit | default | when exceeded |
|---|---|---|
| `MaxHeldWrites`, per connection | 64 writes | that connection's chain breaks (`holdBreaks`) |
| `MaxHeldBytes`, per connection | 4 MiB | that connection's chain breaks |
| `MaxHeldBytesTotal`, all connections | 32 MiB | the chain of the connection whose write would exceed it breaks; with nothing of its own held, that write is dropped |
| `HoldTimeout` | 500 ms from the write's first event (tcap's clock) | the chain breaks where it waits; a re-aligning write then stops waiting for the write before it (see below) |

The timeout is checked as events arrive (at most every 1/8 of it); when
ecapture's output ends, everything still held is decided at once. The
timeout does not apply to the write that would re-align a connection
while it waits for the write after it (the two-write rule above): on a
quiet connection the next request may come seconds later, so it waits
until then, unless a later write is already held (then it is dropped at
the timeout) or a hold limit or the end of capture forces a decision.

After any `hdrGaps` (a header block skipped or lost), that connection's
HPACK decoder starts over, as on a mid-connection attach: requests whose
`:method`/`:path` refer to dynamic-table entries from before the gap
become `partial` until the client re-sends those fields as literals, and
other header fields that can't be resolved are omitted from the emitted
record rather than guessed (counted in `hdrUnknown`).

## The idle warning

If `emitted` hasn't changed for `--idle-warn`, this line is written to
stderr:

```
tcap: WARNING: no requests captured for 60s: the app may be idle or the destination IP set may be stale (dst IPs: 240.240.0.16)
```

`dst IPs` is the destination IP set ecapture has reported so far in its
`[ecapture] info dst filter added host=… ip=…` log lines (`none` if it
reported none). The warning repeats every `--idle-warn` while nothing is
captured.

This usually means either the target app genuinely has no traffic to
`--dst-host` right now, or `--dst-host` resolved to IPs the app isn't
actually using anymore (e.g. a DNS change since start — `--resolve-interval`
controls how fast ecapture catches up).

## `validate`

```sh
./tcap validate [--bodies json|none] <file>...
```

Reads one or more goreplay record files written by a capture run (the
`<stem>_<N><ext>` chunk files a file output writes without `append=1` are
picked up automatically alongside each named file: name the path given to
`--output` to read every chunk, or one chunk to read just that one) and
checks them: every record is a request, `Content-Length` matches the
body, no credential header leaked through (see
[Security model](security.md#credential-headers-stripped)), and (unless
`--bodies none`) every body is valid JSON or NDJSON. Prints a report and
exits `0` if everything checked out, `1` otherwise.

```
Records: 200
NotRequest: 0
CLMismatch: 0
BadBody: 0
HasCredentialHeader: 0
HasAuthorization: 0
Errors: 0
```

`--bodies json` (the default) suits JSON APIs. For gRPC or any other
binary body, use `--bodies none`, or every record counts as `BadBody`.
Exit `2` on a usage error or an unreadable file. A named file that
doesn't exist is not an error by itself (it adds no records), but a run
that read no records at all fails (`Records: 0`, exit `1`). `tcap
validate --help` (or `-h`) prints its usage to stdout and exits `0`.

## `tcap-decode`

`tcap-decode` decodes captured gRPC requests offline into JSON lines,
using the service's `.proto` files at runtime. It is a separate binary
from `tcap` (the capture binary never links the decoder's dependencies),
shipped in the image at `/opt/tcap/tcap-decode` with the well-known
protos at `/opt/tcap/well-known`, and also left in `dist/<arch>/` by the
build. Run it in the capture's debug container, or on any machine with
Docker:

```
Usage of tcap-decode:
  -from string
    	input format: "records" or "raw" (default "records")
  -in string
    	input file or glob (required)
  -max-message-bytes int
    	maximum size, in bytes, a single gRPC message may decompress to; captured traffic is untrusted, so a larger decompressed result is refused (counted as decompressErr) rather than allocated (default 67108864)
  -out string
    	output file, or "-" for stdout (default "-")
  -proto-path string
    	directory of .proto files (required)
  -well-known-path string
    	directory of well-known .proto files (if unset: the well-known/ dir next to this binary, else downloaded to /tmp/well-known-protos; if missing: downloaded)
```

```sh
# inside the image (WORKDIR /opt/tcap), e.g. the capture's debug container
./tcap-decode --in '/tmp/capture*.gor' --from records --proto-path /tmp/proto --out /tmp/decoded.jsonl

# on a laptop, with the captured files and a proto/ directory in the current directory
docker run --rm -v "$PWD:/data" <image> \
  ./tcap-decode --in '/data/cap*.gor' --from records --proto-path /data/proto --out /data/cap.jsonl
```

The image is built for one CPU architecture. On a laptop of another
architecture, add `--platform linux/<arch>` (the image's) to `docker
run`: it runs under emulation, which is slower but fine for an offline
decode. Neither form needs network access: the bundled well-known protos
are used.

- **`--in`** is a file or a glob. Unlike `tcap validate`, it does not find
  gor's `<stem>_<N><ext>` chunk files by itself: use a glob such as
  `'capture*.gor'`.
- **`--from records`** (default) reads goreplay request records as tcap
  renders them: files from a gor-format file output, or records dumped
  from a Kafka topic in the same format. **`--from raw`** reads legacy
  gor binary dumps (raw TCP payload of h2c connections, one gor record
  per captured message, as gor's binary mode wrote them): it sorts each
  connection's records by their timestamp and runs them through the
  adapter, so the same drop rules and default credential-header stripping
  apply. It exists only for such old dumps; tcap itself no longer
  produces them.
- **`--proto-path`** is searched recursively for `.proto` files. Imports
  are resolved from the directory's *parent*: with `--proto-path
  ./proto`, a file imports `proto/foo/bar.proto`.
- **`--well-known-path`**: the directory for `google/api`,
  `google/protobuf` and `validate` imports. If set to an existing
  directory, it is used as is (an empty one is fine if your protos import
  none of them). If unset, a `well-known/` directory next to the
  `tcap-decode` binary is used when there is one (the image ships one, so
  in the image the log says `using well-known protos from
  /opt/tcap/well-known`); otherwise, and whenever the flag names a
  directory that doesn't exist, the files are downloaded from GitHub into
  `/tmp/well-known-protos` (the URLs are logged).
- **`--max-message-bytes`** (default 64 MiB) bounds each gRPC message
  after decompression. gzip and snappy are detected by their magic bytes;
  a message that would decompress past the limit is counted as
  `decompressErr` and skipped, never allocated.

Output is one JSON object per gRPC message (a client-streaming request
with N messages gives N lines, sharing the record's timestamp and
headers):

```json
{"timestamp":1764576000123456789,"method":"echobench.Echo/Call","headers":{"Content-Length":"19","Host":"localhost:6060","content-type":"application/grpc","te":"trailers"},"request":{"id":"req-1","payload":"aGVsbG8="}}
```

- `timestamp`: when tcap first saw the request, in Unix nanoseconds (the
  record's own timestamp).
- `method`: the request's `:path` without its leading `/`.
- `headers`: the request headers as rendered in the record, minus the
  credential headers (see
  [Security model](security.md#credential-headers-stripped)). HTTP/2
  header names stay lowercase; `Host` (from `:authority`) and
  `Content-Length` (the reassembled body's length) are added by tcap when
  it renders the record.
- `request`: the message, decoded with the method's input type and
  marshalled as JSON (protobuf JSON mapping: `bytes` fields are base64).

At the end, one summary line goes to stderr:

```
decoded=200 skipped=0 badEnvelope=0 unknownMethod=0 decompressErr=0
```

- `decoded`: messages written.
- `skipped`: records that aren't requests or don't parse as one, and
  messages whose protobuf failed to decode.
- `badEnvelope`: records whose body isn't an exact run of gRPC message
  envelopes.
- `unknownMethod`: messages whose `:path` matches no method in the loaded
  protos.
- `decompressErr`: compressed messages that no codec could decompress, or
  that exceeded `--max-message-bytes`.

`tcap-decode --help` (or `-h`) prints the usage to stdout and exits `0`.

Exit codes: `0` success, or `--help`/`-h`; `1` nothing decoded from a
non-empty input, or writing `--out` failed (it stops at once); `2` a
usage or setup error (bad flags, a bad glob pattern, an `--in` that
matches no file, an input file that can't be opened, the protos or
well-known protos failed to load). An `--in` that matches no file prints
`tcap-decode: --in "<pattern>" matched no files` to stderr, with no
summary line.

## Replaying gRPC

`gor` cannot replay gRPC: its HTTP output speaks HTTP/1.1 (this is the
one, authoritative statement of that limit — other docs in this repo link
here instead of repeating it). Replay the decoded JSONL with a gRPC load
tool instead, for example [ghz](https://ghz.sh) or [k6](https://k6.io)'s
gRPC module, giving it the same `.proto` files, the `method`, and the
`request` objects as call data.
