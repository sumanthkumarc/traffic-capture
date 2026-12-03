# traffic-capture

Two binaries:

- **`tcap`**, run from inside a `kubectl debug` sysadmin container, captures a target
  application's *requests* and writes them to its output sinks (`--output`: local files,
  a Kafka topic, or stdout). It supervises its capture children, applies self cgroup
  limits, reassembles HTTP/2 (including gRPC) and HTTP/1.1 requests in-process, strips
  credential headers (`Authorization`, `Proxy-Authorization`, `X-Amz-Security-Token`,
  plus any `--strip-header`), and writes each request as a
  [goreplay](https://github.com/buger/goreplay) request record (`--format gor`, the
  default) or as one JSON line (`--format jsonl`).
- **`tcap-decode`**, run offline (it ships in the same image), turns captured gRPC
  request records into JSON lines, using the service's `.proto` files at runtime (no
  code generation). See
  ["`tcap-decode`"](#tcap-decode).

`tcap` has two capture sources:

| `--source` | What it captures | How |
|---|---|---|
| `tls` (default) | A **Go** client's outgoing HTTPS (HTTP/2, gRPC, HTTP/1.1) to one destination host | A patched `ecapture` hooks the Go binary's `crypto/tls` writes with eBPF uprobes, filtered in the kernel by the target's cgroup and the destination IPs |
| `plain` | Cleartext HTTP/1.1 or h2c (e.g. gRPC), any language: requests arriving on the target's own listening port (`--port`) and/or sent to a destination (`--dst-host`/`--dst-ip`) | The patched `ecapture tcp` hooks the kernel's `tcp_sendmsg`/`tcp_recvmsg` (fentry/fexit, or kprobes where the kernel lacks them), filtered in the kernel by the target's cgroup and the destination or the local port (Linux >= 5.5 with BTF). See "Plain source" |

Both sources feed the same in-process reassembly (the "adapter"), so the stats line,
the drop rules and credential-header stripping are the same. A request that may be
corrupt is dropped and counted, never emitted (within the residual risks under "Data
integrity under CPU pressure"). On the plain source, there is one more limit: bytes the
kernel moves without a user buffer are invisible to it (see "What it cannot see" under
"Plain source").

**Kernel requirements.** Kernel BTF (`/sys/kernel/btf/vmlinux`) is part of every floor
below. The default ecapture, the fork's release binary, embeds both CO-RE and non-CO-RE
bytecode; a source build (pinned or dev mode, `make build_core`) embeds CO-RE only. The
`tcp` module behind the plain source loads only the CO-RE bytecode and refuses to run
without BTF. The `gotls` module behind the tls source may fall back to the non-CO-RE
bytecode on a kernel without BTF (release binary only); that path is untested, so BTF
stays in the tls floor too.

| Source | Minimum kernel | Notes |
|---|---|---|
| `tls` | Linux >= 5.2 (x86-64), >= 5.5 (arm64), with BTF | Upstream gotls runs from 4.18 / 5.5, but the cgroup and destination filters tcap relies on need >= 5.2 (`.rodata` globals); below that ecapture ignores them and captures every Go TLS process on the node. Tested only on 6.12 x86-64 and 7.2 arm64, both with BTF; kernels without BTF are untested. |
| `plain`, kprobe route | Linux >= 5.5 with BTF | Checked at start; tcap exits `2` otherwise (see "Plain source"). |
| `plain`, fexit route (default where available) | x86-64 >= 5.17, arm64 >= 6.0, with BTF and `CAP_PERFMON` | BPF trampolines plus the `bpf_get_func_arg`/`bpf_get_func_ret` helpers. Otherwise tcap falls back to the kprobe route and warns once about the host-wide kretprobe return-slot limit (see "Hook modes"). |

Both sources were tested in December 2026 on Amazon Linux 2023 kernel 6.12 x86-64
(staging Kubernetes nodes with an Istio sidecar) and on a 7.2 arm64 VM, with the fexit
route active on both; see the ecapture fork's README for the scenario list.

See your team's internal runbook for cluster-specific steps (admission-policy checks,
finding the real destination host, the deployment run command, and monitoring).

New to eBPF, kprobes or service-mesh traffic redirection? [docs/learn/](docs/learn/README.md)
explains the concepts behind this tool from the kernel up, with diagrams and a glossary.

## Usage

```sh
kubectl debug -n <namespace> <pod> -it --profile=sysadmin --target=<app-container> \
  --image=<traffic-capture-image> -- \
  ./tcap --dst-host <host>[:port] --output <url> [--output <url>...]
```

Every `--output` is a sink URL: its scheme picks the destination (`file`, `kafka`,
`stdout`) and its query parameters configure it; see "Output sinks". Each record goes to
every output. The outputs are opened before anything is captured, so one that cannot be
opened (a missing directory, an unreachable broker, a wrong credential) fails the run
(exit `1`) first. gor output flags after a `--` are no longer accepted: a bare `--` is a
flag error (exit `2`).

**Do not use the stdout sink.** In a container, stdout is the log stream, so captured
request data would land in the container logs, outside the approved sinks. `--output
stdout` is refused (exit `2`) unless you pass `--allow-stdout-output`; check your
data-classification policy first. A file output under `/dev`, `/proc` or `/sys`, or one
that is not a regular file, is refused too, so `file:///dev/stdout` is no way round it.

Example: capture requests to an OpenSearch domain into local gor files (written as
`/tmp/capture_0.gor`, `/tmp/capture_1.gor`, ...), with a 10 minute cap:

```sh
./tcap --dst-host vpc-example.es.amazonaws.com --duration 10m \
  --output file:///tmp/capture.gor
```

Example: capture the gRPC (h2c) requests arriving on the target's own port 6060 into a
Kafka topic:

```sh
./tcap --source plain --port 6060 \
  --output 'kafka://broker:9092/captured-requests'
```

### Flags

`tcap --help` (or `-h`) prints the usage and every flag with its default to stdout and
exits `0`. Each flag takes one or two dashes (`-port` or `--port`). The table below
is the full reference; it matches the flag definitions in
`internal/supervisor/config.go`.

```
Usage:
  tcap [flags] --output <url> [--output <url>...]
  tcap validate [--bodies json|none] <file>...

Every --output is a sink URL (see "Output sinks" below); records are written to all of
them. See README.md for the flag reference, the stats line and exit codes.

Flags:
  -allow-authority value
    	also accept this request Host/:authority on the TLS source, for front doors where the connect host differs from :authority (repeatable; adds to --dst-host)
  -allow-stdout-output
    	permit a stdout output (captured data goes to container logs)
  -allow-unlimited
    	continue past failed safety checks (not for prod)
  -cpu-limit float
    	self CPU limit in cores (default 0.5)
  -dst-host string
    	destination host (host, host:port, or URL; port defaults to 443); with --source plain: outbound capture of the target's requests to it, host:port required
  -dst-ip value
    	static destination ip:port (repeatable); with --source plain: outbound, like --dst-host
  -duration duration
    	stop after this long (0 = until signalled)
  -ecapture-port int
    	local port ecapture streams events to (default 9900)
  -elf string
    	target ELF path (default <procfs>/<target-pid>/exe)
  -format string
    	record format of outputs without ?format=: gor or jsonl (default "gor")
  -idle-warn duration
    	warn if no requests are captured for this long (default 1m0s)
  -jsonl-body string
    	jsonl format body rendering: auto, utf8, base64 (default "auto")
  -mem-limit string
    	self memory limit (default "512Mi")
  -output value
    	output sink URL, e.g. file:///out/cap.gor (repeatable; at least one)
  -plain-hook string
    	plain source: ecapture tcp hook route: auto (fexit where the kernel supports it, else kprobe with a warning), kprobe (kprobe/kretprobe; the host-wide kretprobe return-slot pool can drop reads silently) or fexit (fentry/fexit on BPF trampolines, or fail); the stats line's hooks= shows the route in use (default "auto")
  -port int
    	plain source: inbound capture of the target app's requests on its own listening port. --source plain needs --port and/or --dst-host/--dst-ip; with both, one ecapture tcp --direction both captures the inbound requests (received on --port) and the outbound requests (sent to the destinations), and no responses; tcap parses both as requests (direction=requests)
  -proto string
    	wire protocol: auto (detect per connection), h1, h2 or a registered decoder (see Protocols below) (default "auto")
  -resolve-interval duration
    	re-resolve --dst-host every interval (default 1m0s)
  -source string
    	capture source: tls (ecapture gotls) or plain (plaintext TCP via ecapture tcp: kernel tcp_sendmsg/tcp_recvmsg hooks in the target's cgroup; needs Linux >= 5.5 with BTF) (default "tls")
  -stats-interval duration
    	stats line interval (default 10s)
  -strip-header value
    	also strip this request header, e.g. x-api-key (repeatable; adds to authorization, proxy-authorization, x-amz-security-token)
  -target-pid int
    	target app PID in the shared PID namespace (default 1)

Output sinks:
  ... (generated from the registered sinks; reproduced in "Output sinks" below)

Protocols (--proto, default auto):
  ... (built-ins h1, h2 and the registered decoders; see "Protocols" below)
```

| Flag | Default | Meaning |
|---|---|---|
| `--source` | `tls` | Capture source: `tls` (ecapture gotls, every row below about `--dst-host`/`--elf`/etc. applies) or `plain` (plaintext TCP via `ecapture tcp`, Linux >= 5.5 with BTF; see "Plain source" below). |
| `--dst-host` | (none) | Destination host to capture: `host`, `host:port`, or a URL (scheme/path are stripped, port defaults to 443). TLS source: required unless `--dst-ip` is given. Plain source: outbound capture of the target's requests to it; the port is required (`host:port`), since plaintext services have no default port: without one tcap exits `2`. |
| `--allow-authority` | (none) | **TLS source only. Repeatable.** Also accept requests whose `Host`/`:authority` (port ignored, any case) is this name; it adds to `--dst-host`, which stays accepted. Use it for a shared front door (a gateway or ingress) whose `:authority` differs from the host the app connects to: there every request would otherwise be dropped as `authMismatch`. The value is normalised like `--dst-host` (scheme, path and port stripped, lowercased); duplicates and a value equal to `--dst-host` are ignored. Rejected (exit `2`) with `--source plain`, without `--dst-host` (with `--dst-ip` alone the guard is off), or when the value has no host. The records keep the request's own `Host`. |
| `--dst-ip` | (none) | Static `ip:port` destination (repeatable). Unioned with `--dst-host`'s resolved IPs by the patched ecapture. Plain source: outbound, like `--dst-host`. |
| `--resolve-interval` | `60s` | How often ecapture re-resolves `--dst-host` to IPs (both sources; on the plain source only with `--dst-host`). |
| `--target-pid` | `1` | The app's PID in the shared PID namespace (the default is correct for `kubectl debug --target=<app>`). Applies to every source. |
| `--elf` | `<procfs>/<target-pid>/exe` | **TLS source only.** ELF path ecapture instruments. Rejected with `--source plain` (ecapture tcp hooks the kernel, not a binary). |
| `--port` | (none) | **Plain source only.** Inbound capture: the target app's own listening port. The plain source needs `--port` and/or `--dst-host`/`--dst-ip`; with both, one `ecapture tcp --direction both` captures the inbound requests (received on `--port`) and the outbound requests (sent to the destinations) -- request streams only, no responses; tcap parses both as requests (`direction=requests`). |
| `--plain-hook` | `auto` | **Plain source only** (rejected with `--source tls`, exit `2`). The hook route of `ecapture tcp`, passed as `--hook`: `auto` (fexit where the kernel supports it, else kprobe with a warning), `kprobe` (force the kprobe/kretprobe pair) or `fexit` (force fentry/fexit; ecapture, and so tcap, fails if the kernel cannot load or attach it). Any other value exits `2`. The route in use is `hooks=` on the stats line; see "Hook modes" under "Plain source". |
| `--cpu-limit` | `0.5` | Self CPU limit, in cores; must be in `(0, 64]`. |
| `--mem-limit` | `512Mi` | Self memory limit (accepts `Ki`/`Mi`/`Gi`/`K`/`M`/`G` suffixes or a plain byte count). |
| `--idle-warn` | `60s` | Warn if no requests have been captured for this long; `0` disables the warning. |
| `--duration` | `0` (until signalled) | Stop automatically after this long. |
| `--ecapture-port` | `9900` | Local port ecapture streams its JSONL events to (both sources; give concurrent sessions in one pod different ports). |
| `--stats-interval` | `10s` | How often the stats line is printed. |
| `--allow-unlimited` | `false` | Continue past a failed safety check (own-cgroup isolation, pod headroom, cgroup self-limiting) instead of refusing. Logs a `WARNING:` and proceeds. **Not for production.** It never overrides the target-cgroup check: if `<cgroupfs><target cgroup>/cgroup.procs` doesn't exist, the run is refused (exit `2`), because ecapture would otherwise disable cgroup filtering and capture every cgroup on the node. |
| `--output` | (none) | **Required, repeatable.** An output sink URL, e.g. `file:///out/cap.gor` or `kafka://broker:9092/topic`; see "Output sinks". Each record is written to every output. An invalid URL is a flag error (exit `2`) whose message names the sink and the parameter, never a parameter's value. |
| `--format` | `gor` | Record format of every output without its own `?format=`: `gor` (goreplay request records) or `jsonl` (one JSON object per line; see "JSONL output"). Accepts any registered encoder, the same set as `?format=`; anything else exits `2` with the list. |
| `--jsonl-body` | `auto` | Body rendering of the `jsonl` format: `auto` (a JSON string when the body is valid UTF-8, else base64), `utf8` or `base64`. It has no effect on `gor` outputs. |
| `--strip-header` | (none) | **Repeatable.** Also strip this request header (any case), e.g. `--strip-header x-api-key`. Adds to the default list (`authorization`, `proxy-authorization`, `x-amz-security-token`), never replaces it; see "Credential headers stripped" under "Security model". A name that is not a valid HTTP header name is a flag error (exit `2`). |
| `--proto` | `auto` | Wire protocol of the captured connections: `auto` (detect per connection), `h1` or `h2` (pin the built-in HTTP/1.1 or HTTP/2 decoder), or a registered decoder's name (pin it); see "Protocols". Any other value is a flag error (exit `2`) naming the accepted values. |
| `--allow-stdout-output` | `false` | Permit a stdout output (`--output stdout`), which sends captured request data to the container logs. Check your data-classification policy first. |

### Output sinks

An output is a URL whose scheme selects the sink and whose query parameters configure it.
Every sink also takes `format=gor|jsonl`, which overrides `--format` for that output, so
one run can write the same records in both formats (outputs fan out: each record goes
to every output in turn). `tcap --help` ends with this list, generated from the sinks'
own declarations:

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

("default gor" follows `--format`: `tcap --format jsonl --help` shows `default jsonl`.)

At startup tcap prints one `tcap: output <url>` line per output, the URL exactly as
given. A URL never holds a secret: credentials in it (`user:pass@host`) and parameters
that come only from the environment are refused.

**file.** `file:///abs/path.gor` writes numbered chunks next to the named path, the way
gor's `--output-file` names them: `cap.gor` becomes `cap_0.gor`, `cap_1.gor`, ...;
`cap.gor.gz` (gzip-compressed, chunk by chunk) becomes `cap.gor_0.gz`, `cap.gor_1.gz`,
.... Numbering continues after the highest chunk already present, so a restarted capture
never overwrites an earlier one. `append=1` writes the one file at the exact path instead
(truncated first, never rotated). The first chunk is created when the output is opened,
so a bad path fails before capture starts; directories are not created. A path under
`/dev`, `/proc` or `/sys`, or a target that is not a regular file, is refused.

```sh
./tcap --dst-host api.example.com --output 'file:///data/capture.gor?size-limit=64MB'
```

`tcap validate /data/capture.gor` (the name given to `--output`) reads every chunk of
that output; `tcap validate /data/capture_0.gor` reads just that chunk.

**kafka.** `kafka://host:port[,host:port...]/topic` produces one message per record,
keyed by the capture's connection (so one connection's requests stay in order within a
partition), with the headers `tcap-format`, `tcap-source` and `tcap-kind`. Opening the
output checks within 10s that a broker answers (over TLS and SASL when set) and that the
topic exists (topics are never auto-created), so a dead broker, a wrong password or a
missing topic fails the run before capture starts. `sasl=` requires `tls=1`; the SASL
username and password come only from `TCAP_KAFKA_SASL_USER` and
`TCAP_KAFKA_SASL_PASSWORD`. `batch-bytes` (default 1MB) also caps a single message: a
larger record is counted as a delivery failure (`sinkErrors`), so size it to the
brokers' `max.message.bytes`. When `max-buffered` records await acknowledgement, writes
block (back-pressure) rather than drop; on a stop, records still buffered are flushed
within 10s. Any record not delivered -- left over at close, or failed earlier -- is
counted in `sinkErrors` and makes tcap exit `1`.

```sh
TCAP_KAFKA_SASL_USER=capture TCAP_KAFKA_SASL_PASSWORD=... \
  ./tcap --source plain --port 6060 \
  --output 'kafka://b-1.example:9096,b-2.example:9096/captured-requests?tls=1&sasl=scram-sha-512'
```

**stdout.** `stdout` writes each record to tcap's standard output, flushed as it is
written, only with `--allow-stdout-output` (see "Usage": in a container this is the log
stream).

```sh
./tcap --dst-host api.example.com --allow-stdout-output --format jsonl --output stdout
```

#### JSONL output (k6 and general tooling)

`?format=jsonl` (or `--format jsonl` for every output) writes one compact JSON object per
line instead of gor records. Every line starts with the same envelope, in this order:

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

- `headers`: `[name, value]` pairs in wire order, duplicates kept, names as captured
  (lower-case for h2; HTTP/1.1 keeps the client's case, e.g. `Content-Type`). Pseudo-headers and Host are not
  included (`authority` has the `:authority`/Host value); the credential headers
  (`authorization`, `proxy-authorization`, `x-amz-security-token`, plus any
  `--strip-header`), `content-length` and `transfer-encoding` are never captured. The
  jsonl encoder also refuses, with an error naming the header, a request that still
  carries one of the three default credential headers.
- `body` / `body_encoding`: `--jsonl-body auto` (default) writes the body as a JSON string
  (`utf8`) when it is valid UTF-8 text, else as padded standard base64 (`base64`).
  `--jsonl-body utf8` always writes a string (invalid bytes become U+FFFD, so binary bodies are
  damaged); `--jsonl-body base64` always writes base64. `body_len` is the raw body length.
- `hdr_unknown`: `true` when some header could not be decoded (an HPACK reference from before a
  mid-connection attach) and was left out.
- `grpc`: present only when the content-type begins with `application/grpc` (so also
  `application/grpc+proto` and the grpc-web types); `service`/`method` come from the path,
  `encoding` from `grpc-encoding` when present.

Lines of any other record kind carry the envelope followed by a single `data` field.

Note: `ts_ns` is larger than 2^53, so JavaScript's `JSON.parse` rounds it. In k6 use `ts`
(or `Date.parse(r.ts)`), not `ts_ns`.

##### Replaying with k6

Write one file with `file:///data/capture.jsonl?format=jsonl&append=1` (without `append=1`
the file sink writes numbered chunks `capture_0.jsonl`, `capture_1.jsonl`, ...), then:

```js
import http from 'k6/http';
import encoding from 'k6/encoding';
import { SharedArray } from 'k6/data';

const BASE = __ENV.BASE_URL; // e.g. the staging service's scheme://host:port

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

`Object.fromEntries` keeps only the last value of a repeated header; build the headers
object yourself if duplicates matter. Captured requests carry no credential headers; add
the target environment's own credentials in the script (and re-sign SigV4 requests).

gRPC requests (lines with a `grpc` object) cannot be replayed with `http.request`: use
k6's gRPC client (`k6/net/grpc`) with the service's `.proto` files, using `grpc.service`
and `grpc.method` to pick the call. The body is the gRPC length-prefixed protobuf frame,
not JSON. To turn captured protobuf bodies into JSON, use `tcap-decode` with the proto
files: it reads gor-format records (`--from records`), so add a second, gor-format output
next to the jsonl one (outputs fan out) and decode that.

### Protocols

tcap decodes HTTP/1.1 and HTTP/2 itself (built in) and can be extended with registered
protocol decoders; `tcap --help` ends with the list this build has (today none beyond
the built-ins).

- **Auto-detection** (`--proto auto`, the default) decides each connection from its first
  captured write: the HTTP/2 preface or a plausible HTTP/2 frame header means HTTP/2, an
  HTTP/1.1 request line means HTTP/1.1; otherwise each registered decoder is asked in
  name order, and the first that recognises the bytes takes the connection (one that
  needs more bytes to tell gets the next write appended, up to 16KiB). A write nobody
  recognises is dropped and detection retried on the next one. A connection keeps the
  protocol it was given for its lifetime.
- **Pinning** (`--proto h1`, `--proto h2` or `--proto <decoder>`) skips detection: every
  connection is that protocol from its first byte. Pin when you know what the target
  port speaks, for example a plain-source capture of a Redis or Postgres port: a
  connection attached mid-stream is handed to the decoder from its first captured byte
  (to resync on its own protocol boundaries) instead of having its writes dropped until
  one happens to look like a known protocol's start, and a payload that happens to
  resemble HTTP is never mistaken for it. A wrong pin is not detected by tcap: check
  the stats line.

Records from a registered decoder flow to the same outputs as HTTP ones. They are
counted only in the `ext*` stats fields, never in `emitted` (see "The stats line"). The
`--dst-host` authority guard (`authMismatch`) does not apply to them: a non-HTTP protocol
has no `Host`/`:authority` to check.

On the plain source, a registered decoder sees only the reads of connections it owns.
ecapture tcp's connection id carries a direction token
(`tcp:<pid>_<send|recv>_<local>-<remote>`), so one socket's writes and reads arrive as
two connections. The adapter's `both` direction (writes as requests, reads as responses
on one connection) therefore delivers no reads to decoders today. The CLI never selects
it: `--port` with `--dst-*` is `requests`, two request streams. This is a follow-up in
`docs/issues/0002`.

#### Adding a protocol decoder

1. Create a package under `internal/decoder/<name>` implementing `adapter.Decoder`
   (`Name`, `Sniff`, `WantsRead`, `NewConn`) and `adapter.ConnDecoder` (`Feed`, `Resync`,
   `Flush`, `Stats`); see the doc comments in `internal/adapter/decoder.go` and the
   test-only `echo` decoder in `internal/adapter/echo_decoder_test.go`.
2. Its `init()` calls `adapter.RegisterDecoder`. `auto`, `h1` and `h2` are reserved names.
3. Add one blank import of the package to `cmd/tcap/main.go`. Nothing else changes:
   `--proto <name>`, auto-detection, `--help` and the stats line pick it up.
4. Its records are a new `record.Record` kind (embed `record.Common`; `Kind()` returns the
   kind name). The `jsonl` format encodes any kind as the usual envelope plus a `data`
   object; the `gor` format cannot (`sink.ErrUnsupportedRecord`), so such a capture
   needs `--format jsonl` (or `?format=jsonl`). `--proto <name>` with any gor-format
   output is a flag error (exit `2`). Under `--proto auto`, a decoder record reaching a
   gor-format output is dropped, counted in `extLost`, and warned about once per kind
   and format (`records of kind "<kind>" cannot be encoded by the configured format and
   were dropped`); the capture carries on. Replaying it is up to your own tooling: gor
   replays HTTP only.
5. The decoder owns credential handling: the adapter strips credential headers from HTTP
   only, so the decoder must redact secrets (Redis `AUTH`, the Postgres
   `PasswordMessage`, ...) before emitting a record, and never log record contents.
   Duplicates too, for now: ecapture's uprobe can re-fire a write, and the adapter does
   not yet drop such repeats for registered decoders (that needs a Prev-chain check), so
   a decoder over the TLS source must tolerate an exact repeat of the previous write or
   deduplicate it itself.
6. Account for every request it sees the start of in exactly one of
   `Stats().Emitted`, `Partial` (still incomplete at `Flush`) or `Lost` (in flight at a
   `Resync`), and never emit a record that may be corrupt.

### Plain source

`--source plain` captures cleartext HTTP/1.1 or h2c (for example gRPC) from a program
written in any language. tcap runs `ecapture tcp`, the patched ecapture's TCP module. It
hooks the kernel's `tcp_sendmsg` and `tcp_recvmsg` (fentry/fexit or kprobes, see "Hook
modes" below) and keeps only sockets
owned by processes in the target's cgroup. It streams each call's bytes to the same
in-process adapter as the TLS source: the same loopback listener and peer check, the
same shutdown order, drop rules and credential-header stripping, and the same stats line,
labelled `source=plain direction=... hooks=...`. `--elf` is rejected, because there is
no binary to instrument.

**Hook modes.** ecapture tcp hooks the two functions by one of two routes, chosen by
`--plain-hook` (passed to it as `--hook`):

- **fexit.** An fentry program runs at the function's entry and an fexit program at its
  return, both called by a BPF trampoline the kernel installs at the function's ftrace
  spot. The trampoline keeps no shared pool, so a call blocked inside the function holds
  nothing that other calls need.
- **kprobe.** A kprobe at the entry and a kretprobe at the return. A kretprobe takes one
  return slot from a host-wide pool of max(10, 2 × CPUs) at every entry, by every process
  on the node, and a thread blocked in the call holds its slot until the call returns;
  past the pool size the return is skipped silently (see "Evicted in-flight calls" below).

Both routes use the same maps, filters and events. `auto` (the default) picks fexit when
the kernel has BTF, the tracing program type and the `bpf_get_func_arg`/`bpf_get_func_ret`
helpers, and the fexit programs load and attach; otherwise it falls back to kprobe and
says why. `kprobe` forces the kprobe route; `fexit` forces fexit and fails (ecapture exits
non-zero) when the kernel cannot run it. The floors: the kprobe route needs Linux >= 5.5
with BTF. The fexit route also needs BPF trampolines for the architecture (x86-64 >= 5.5,
arm64 >= 6.0) and the `bpf_get_func_arg`/`bpf_get_func_ret` helpers (Linux >= 5.17), so
in practice x86-64 >= 5.17 and arm64 >= 6.0. It also needs `CAP_PERFMON`, which the
privileged debug container has. The local 7.2 arm64 VM and the 6.12 staging nodes are
above every floor.

ecapture logs the route it attached, which tcap prints after its startup line as
`tcap: plain source: hooks=fexit` or `tcap: plain source: hooks=kprobe`, and the stats
line carries it as `hooks=` (`unknown` until ecapture has logged it). On the kprobe route
ecapture logs `tcp module: WARNING: kretprobe return slots are limited to max(10,
2*CPUs)=<N> for the whole host; ... Reason: <reason>` (forwarded as `[ecapture] ...`),
and tcap adds one line:

```
tcap: WARNING: plain source is running on kretprobes; reads may be dropped silently when the host-wide return-slot pool (max(10, 2*CPUs)) is exhausted; see docs/issues/0004
```

When you see it, read the `Reason:`. If it is `--plain-hook kprobe`, drop the flag. If
the kernel lacks a feature, the capture still works, but reads can go missing whenever
many threads on the node block in `tcp_recvmsg` or `tcp_sendmsg` (blocking-socket
servers, thread-per-connection programs); Go, nginx and other event-loop programs hold a
slot only briefly. Prefer a node with a newer kernel, or treat the counts as a lower
bound. Background:
[`docs/learn/02-ftrace-trampolines-fentry-fexit.md`](docs/learn/02-ftrace-trampolines-fentry-fexit.md)
and [`docs/issues/0004-tcp-module-follow-ups.md`](docs/issues/0004-tcp-module-follow-ups.md).

**Inbound, outbound or both.**

| Flags | ecapture tcp | `direction=` | `--target-pid` |
|---|---|---|---|
| `--port P` (inbound: requests arriving on the target's own listening port) | `--direction recv --local-port P` | `read` (the server's reads are the request stream) | the server |
| `--dst-host`/`--dst-ip` (outbound: requests the target sends to a destination) | `--direction send --dst ...` | `write` | the client |
| both | `--direction both --local-port P --dst ...` | `requests` | a process that is both server and client; otherwise run two tcap sessions |

With both, ecapture tcp captures the inbound and the outbound request streams on their
different connections, and no responses. tcap parses both as requests. The destination
filter (`--dst`/`--dst-host`, re-resolved every `--resolve-interval`) and the local-port
filter run in the kernel. On this source, tcap's own destination-authority guard and
dst-port filter are off even with `--dst-host`, because ecapture tcp's events carry no
`dst_port` and the kernel filter already enforces the destination. `authMismatch` is
therefore always `0`.

**Through a service-mesh redirect.** A sidecar mesh redirects the app's outbound
connections to its proxy with a NAT rule in the netfilter `OUTPUT` chain. NAT rewrites
the packets, not the socket. A packet capture on `lo` sees every outbound call as
`127.0.0.1:<proxy port>`, and the real destination survives only in connection tracking.
ecapture tcp reads the destination from the socket itself (`struct sock`), which still
holds the address the application connected to. So `--dst-host <svc>` selects outbound
plaintext calls by their real destination on a meshed pod, before the sidecar encrypts
them. Inbound, the sidecar is expected to deliver plaintext to the app's own port, which
`--port` captures (expected behaviour, not tested here).

That is the design reason in
[`docs/issues/0002-plaintext-socket-probe.md`](docs/issues/0002-plaintext-socket-probe.md).
The e2e scripts run no mesh, so verify it on your cluster. A redirect that rewrites the
socket's own destination when it connects (a cgroup `connect4` eBPF hook, which some
CNIs' socket load balancing uses) is a different case: the socket then holds the
rewritten address, so `--dst-host <service>` matches nothing. Use `--dst-ip` with the
rewritten address, or capture inbound (`--port`) on the receiving side instead.

**Segments.** ecapture tcp splits each call's bytes into events of at most 16 KiB, one
or more per iovec. A segment that is not the last of its call can therefore be shorter
than 16 KiB. The adapter finds call boundaries by each event's `Last:`/`Seg:` fields,
never by segment size. Anything else consuming ecapture tcp's output must do the same.
`Prev:` chains a socket's calls per process and direction, so the HTTP/2 alignment and
reorder buffer work as on the TLS source (see "Data integrity under CPU pressure").

**What it cannot see.** These paths never enter `tcp_sendmsg`/`tcp_recvmsg` as user
buffers, so their bytes are not captured:

- Sends by `sendfile`, `splice` or `MSG_SPLICE_PAGES`, for example a Go `io.Copy` from
  a file to a connection.
- Receives by `splice` and other `tcp_read_sock` users, `TCP_ZEROCOPY_RECEIVE` and
  io_uring zero-copy receive.
- Sockets whose protocol operations are replaced: sockmap (`sk_msg` programs, as used by
  some CNIs' socket acceleration; check `bpftool prog list` on the node) and kTLS.
- TCP Fast Open data sent with the connect (`MSG_FASTOPEN`): the socket has no
  destination port yet.

`Prev:` does not reveal such a gap, so tcap is not told about it. As with any missing
bytes, the requests involved are dropped and counted only once the bytes after the gap
fail to parse. Reads with `MSG_PEEK`, `MSG_ERRQUEUE`, `MSG_OOB` or `MSG_TRUNC` are
skipped on purpose: peeked bytes are captured once, by the read that consumes them, and
a `MSG_TRUNC` read discards its bytes without copying them to the caller.

**Evicted in-flight calls.** ecapture tcp parks each in-flight call's buffers in a
bounded LRU map (10240 entries per direction) between the hook's entry and its return.
Under extreme concurrency (many threads blocked in a read, or more rarely in a send on a
full buffer), a parked call can be evicted. That call then never produces an event: the
next call's `Prev:` shows no gap, and ecapture logs no "samples lost" line. On HTTP/2
the evicted bytes show up as `lost` (the stream ids skipped, or the requests in flight
at the resulting chain break) and sometimes as `outOfOrder`. On HTTP/1.1 they show up
only as `resyncDrops`, and only when the bytes after the hole fail to parse: a request
whose bytes straddled the evicted call is then dropped at the next resync. When those
bytes happen to parse, nothing counts the hole: a request entirely inside the evicted
call is simply missing, and one whose body straddled it can be emitted with a wrong
body (see "Residual risk, HTTP/1.1" under "Data integrity under CPU pressure").

A second cause has the same symptoms and is host-wide, but **only on `hooks=kprobe`**:
kretprobe exhaustion. The return probe on `tcp_recvmsg`/`tcp_sendmsg` takes one return
slot per call in flight, at every entry by every process on the node, whatever the
filters then reject, and a thread blocked in a read holds its slot until the read
returns. Past the limit the kernel skips the return probe, so that call produces no
event, no `Prev:` gap and no "samples lost" line, exactly like an eviction. The pool is
the kernel default, max(10, 2 × CPUs). Measured on a 12-CPU VM with 200 threads blocked
in reads on the captured port: 24 of the 200 reads captured on the kprobe route, 200 of
200 on the fexit route. On `hooks=fexit` (the default where the kernel supports it, see
"Hook modes") there is no such pool and only the LRU eviction above applies. On
`hooks=kprobe`, programs that read with blocking sockets on many threads (anywhere on the
node) are a loss risk; Go, nginx and other event-loop programs read non-blocking and hold
a slot only briefly. See
[`docs/issues/0004-tcp-module-follow-ups.md`](docs/issues/0004-tcp-module-follow-ups.md).

**Kernel.** ecapture tcp loads only CO-RE bytecode (the release binary also embeds a
non-CO-RE build of it, which the tcp module refuses), so it needs the kernel's BTF, and its
kprobes' argument handling needs Linux 5.5 or later. Before applying any self-limit or
starting anything, tcap checks `/sys/kernel/btf/vmlinux` and the kernel release. It
refuses (exit `2`, not overridable by `--allow-unlimited`) with:

```
tcap: ecapture tcp needs Linux >= 5.5 with BTF (/sys/kernel/btf/vmlinux); found <release> (refusing)
tcap: ecapture tcp needs Linux >= 5.5 with BTF (/sys/kernel/btf/vmlinux); found <release> (BTF not readable: <error>) (refusing)
```

At startup tcap logs the direction it derived and, for outbound capture, the destination
set the kernel filter gets (`--dst-host` as `host:port`, then each `--dst-ip`), for
example `tcap: plain source: direction=read (ecapture tcp --direction recv)` or
`tcap: plain source: direction=write (ecapture tcp --direction send) dst=svc:6060`.
That line is printed before ecapture starts; the hook route follows on its own line once
ecapture has attached (`tcap: plain source: hooks=fexit`, see "Hook modes").
Open work on the tcp module (`dst_port` in the events, untested kernel paths) is
in [`docs/issues/0004-tcp-module-follow-ups.md`](docs/issues/0004-tcp-module-follow-ups.md).
On amd64, use an image tagged 20261202-v2 or later. The 20261202-v1 tcp programs are
rejected by the verifier on 6.12 kernels. The amd64 plain source has not yet been run
end to end.

There is no flag for `ecapture`'s binary path (it is found next to the running `tcap`
binary), the cgroup/proc filesystem roots or the ecapture accept timeout (fixed at 60s).

`ecapture` gets `GOMEMLIMIT` set to 60% of `--mem-limit` (in MiB), on both sources, so
its GC works harder well before the shared cgroup limit is reached. The rest is tcap's
own, which runs the adapter and the sinks in-process.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean stop (SIGINT, SIGTERM or SIGHUP, `--duration` elapsed, or cancellation) with every output closed without error, or `--help`/`-h`. |
| `1` | ecapture exited on its own, or never connected within the accept timeout; an output could not be opened (`tcap: open outputs: …`, before any capture starts); the adapter stopped (`adapter exited unexpectedly: …`, e.g. an output's write failed, or `ecapture events lack TS: needs patch 0003` / `ecapture events lack Last/Seg/Prev: needs patch 0004` when the ecapture binary isn't the bundled patched one). On a stop, also: an output's close failed or had not finished within 10s (`tcap: sink close: …`) -- records it had accepted may not have been delivered -- or the adapter was still running 10s after the capture child stopped, so its pending output writes were cancelled (`WARNING: the adapter was still running …`; records may be lost), or the adapter stopped with an error while draining (`tcap: adapter stopped with error: …`, e.g. an output's write failed on a full disk). Records an output accepted but never delivered also make a stop exit `1`, even when every close succeeded: after the outputs are closed, a non-zero `sinkErrors` is reported as `tcap: <n> records were not delivered by the sinks (see sinkErrors)`. For a child failure, the child's name and its last 20 output lines are printed to stderr; an adapter error prints only its own message. |
| `2` | Refused: a flag/config error, a failed safety check without `--allow-unlimited`, a target cgroup that doesn't exist (even with `--allow-unlimited`), or, on the plain source, a kernel without BTF or older than 5.5. |

### The stats line

Every `--stats-interval`, one line is written to stderr, naming the source and the
adapter's direction. Both sources run the same adapter and print the same fields; the
plain source's line is labelled `source=plain direction=<write|read|requests>
hooks=<fexit|kprobe|unknown>`:

```
tcap: stats source=tls direction=write emitted=1234 partial=3 dupFrames=5 hdrGaps=0 authMismatch=0 truncated=1 lost=2 outOfOrder=1 hdrUnknown=7 grpcBadEnv=0 chainBreaks=4 anchors=4 writeDrops=9 holdBreaks=1 held=65536 uncountableTails=0 extRequests=0 extEmitted=0 extPartial=0 extLost=0 foreignConns=0 sinkErrors=0 resyncDrops=0 cpu=12.3% mem=88MiB
```

- `hooks` — plain source only (absent on the TLS source): the hook route ecapture tcp
  attached, `fexit` or `kprobe`, or `unknown` until ecapture has logged it (see "Hook
  modes" under "Plain source"). On `kprobe` some reads can be dropped silently.
- `emitted` — HTTP request records handed to the outputs so far (every output accepted
  them). A registered decoder's records are counted in `extEmitted` instead.
- `partial` — requests seen but not emitted (missing method/path, usually a mid-stream
  attach whose headers weren't fully captured).
- `dupFrames` — duplicates dropped: HTTP/2 header frames and, on the TLS source, whole
  writes ecapture reported twice (its uprobe occasionally re-fires on the same write)
  and events delivered twice; DATA frames or HTTP/1.1 request chunks elsewhere.
- `hdrGaps` — HTTP/2 header blocks given up on (never captured, or arriving too late
  to decode in stream order); each one restarts that connection's HPACK decoder.
- `authMismatch` — requests dropped because their `Host`/`:authority` didn't match
  `--dst-host` or any `--allow-authority` (only checked when `--dst-host` is set, on the
  TLS source; always `0` on the plain source, whose destination is filtered in the
  kernel).
- `truncated` — ecapture events whose declared length exceeded the data they carried
  (counts events, not requests); the request they belong to is dropped, never emitted
  with a cut-off body. In practice an oversized write shows up as `outOfOrder`/`lost`
  instead, because ecapture splits it into 16KiB chunks.
- `lost` — requests seen (or known to exist from their stream id) but dropped because
  some of their bytes were missing: never emitted with a possibly wrong body. Includes
  HTTP/2 streams given up on (`hdrGaps`), streams evicted by the per-connection cap,
  requests in flight when ecapture reported lost perf samples or when the capture
  stopped, requests whose header block failed to decode, requests whose body didn't
  match their own `content-length`, HTTP/2 requests without a `content-length` whose
  body came from more than one DATA write (it can't be checked for a missing frame;
  gRPC requests are checked a different way instead -- see `grpcBadEnv`), and gRPC
  requests whose body failed that check. On the HTTP/2 plain source it also includes
  reads (more rarely sends) ecapture tcp dropped silently; on HTTP/1.1 they show up only
  as `resyncDrops`, and only when the bytes after them fail to parse (see "Evicted
  in-flight calls" under "Plain source").
- `outOfOrder` — requests dropped because ecapture delivered their bytes out of
  kernel-timestamp order (a large write's chunks separated by other writes, a write
  overtaken by a later one while the frame it continues waited, or a stream's DATA
  frames out of order), which would otherwise have spliced the wrong bytes into them. Non-zero means the capture is CPU-starved (see `--cpu-limit`):
  `--perf-reorder` only re-sequences events within a 10ms window. Needs the bundled
  ecapture's patch 0003 (event timestamps).
- `hdrUnknown` — emitted records that left out at least one header field the HPACK
  decoder couldn't resolve (after a mid-connection attach or an `hdrGaps` reset). A
  subset of `emitted`. These records may lack e.g. `Content-Type` or `Host`; whether to
  drop them or default those headers on replay is up to you.
- `grpcBadEnv` — gRPC requests (`content-type: application/grpc*`, which never sends
  `Content-Length`) dropped because their body didn't parse as consecutive gRPC message
  envelopes consuming it exactly. A subset of `lost`.
- `chainBreaks`, `anchors`, `writeDrops` — **HTTP/2 only** (both sources: ecapture's `Last:`/`Seg:`/`Prev:` fields). How often a
  connection's write sequence broke (a chunk missing, a write whose predecessor was
  dropped, a held write that waited too long, ...), how often it re-aligned on a write
  that is exactly whole frames (together with the write after it), and how many hooked
  writes were dropped unparsed (see "Data integrity under CPU pressure"). These count
  writes, not requests: the requests involved are in `lost`/`outOfOrder`.
- `holdBreaks`, `held` — **HTTP/2 only** (both sources: ecapture's `Last:`/`Seg:`/`Prev:` fields). The reorder buffer: chain breaks
  because a held write waited longer than the hold timeout or a hold limit was reached
  (a subset of `chainBreaks`; the requests in flight count as `outOfOrder`), and the most
  bytes held at once across all connections (peak, bytes). See "Hold limits" below.
- `uncountableTails` — **HTTP/2 only** (both sources: ecapture's `Last:`/`Seg:`/`Prev:` fields). Finished connections on which a write
  that may have carried a request was dropped after the last request header block that
  was parsed. A request whose header block was in such a write leaves no trace (no later
  stream id skips it), so it is in no counter: with `uncountableTails > 0` the counters
  can add up to less than the requests sent. That shortfall is inherent, not a bug. It
  should be `0` at the end of a normal run; it can over-report (the dropped write may
  have carried only body data, already counted).
- `extRequests`, `extEmitted`, `extPartial`, `extLost` — connections handled by a
  registered protocol decoder (see "Protocols"), summed over those connections from the
  decoders' own counters: requests whose start the decoder saw, records it emitted,
  requests still incomplete when their connection went away (idle eviction or
  shutdown), and requests in flight when bytes were lost or arrived out of order. All
  `0` unless such a decoder is registered and took a connection.
- `foreignConns` — connections to the ecapture listener closed because they weren't held by the child tcap itself started (verified
  via procfs on Linux; not checked, and always `0`, elsewhere). The debug container
  shares its network namespace with the target pod, so another process there could
  otherwise connect to this loopback port.
- `sinkErrors` — records the outputs accepted whose delivery later failed, summed over
  every output: the kafka sink counts records the brokers never acknowledged (it logs
  the first failure once, never a credential, and only counts the rest). The file and
  stdout sinks write synchronously, so their errors stop the adapter instead and they
  add `0` here. The count is final only once the outputs are closed (the last stats
  line, printed after shutdown); non-zero then makes the run exit `1`. Records still unflushed at close are counted here
  and also named in the `tcap: sink close:` error; they are the same records, not
  additional ones.
- `resyncDrops` — buffered bytes the adapter dropped unparsed to resync onto a request
  or frame boundary: bytes that do not start an HTTP/1.1 request or a plausible HTTP/2
  frame, a malformed or over-long HTTP/1.1 request, or a connection's first bytes when
  no protocol could be detected in them. Typical causes are a mid-stream attach and a
  hole in the captured byte stream. Counts drops, not requests: on HTTP/2 the requests
  involved are also in `lost`/`outOfOrder`; on HTTP/1.1 this is the only signal of such
  a hole (see "Evicted in-flight calls" under "Plain source").
- `cpu`/`mem` — this process's own cgroup CPU% (over the stats interval) and memory
  (MiB). Shown as `cpu=? mem=?` if cgroup usage can't be read.

Each HTTP request the client sent on a captured connection is normally counted once, in
`emitted`, `partial`, `authMismatch`, `lost` or `outOfOrder`. Exceptions: HTTP/2 requests
cancelled with `RST_STREAM`, HTTP/1.1 bytes dropped while resyncing onto a request
boundary, and the uncountable tails above (`uncountableTails`), aren't counted in any of
them.

Registered decoders have their own, separate identity: `extEmitted + extPartial +
extLost == extRequests`. Bytes a decoder discards while resyncing onto a protocol
boundary belong to no request it saw the start of, so they are in none of them.

#### Hold limits

The TLS source's reorder buffer (HTTP/2 with the bundled ecapture's `Prev:` field, see
"Data integrity under CPU pressure") holds a write that arrives before the write it
follows. Its limits are set on the adapter (`adapter.Config`; there are no flags for
them), with these defaults:

| limit | default | when exceeded |
|---|---|---|
| `MaxHeldWrites`, per connection | 64 writes | that connection's chain breaks (`holdBreaks`) |
| `MaxHeldBytes`, per connection | 4 MiB | that connection's chain breaks |
| `MaxHeldBytesTotal`, all connections | 32 MiB | the chain of the connection whose write would exceed it breaks; with nothing of its own held, that write is dropped |
| `HoldTimeout` | 500 ms from the write's first event (tcap's clock) | the chain breaks where it waits; a re-aligning write then stops waiting for the write before it (see below) |

The timeout is checked as events arrive (at most every 1/8 of it); when ecapture's output
ends, everything still held is decided at once. The timeout does not apply to the write
that would re-align a connection while it waits for the write after it (the two-write
rule below): on a quiet connection the next request may come seconds later, so it waits
until then, unless a later write is already held (then it is dropped at the timeout) or a
hold limit or the end of capture forces a decision.

After any `hdrGaps` (a header block skipped or lost), that connection's HPACK decoder
starts over, as on a mid-connection attach: requests whose `:method`/`:path` refer to
dynamic-table entries from before the gap become `partial` until the client re-sends
those fields as literals, and other header fields that can't be resolved are omitted
from the emitted record rather than guessed (counted in `hdrUnknown`).

### The idle warning

If `emitted` hasn't changed for `--idle-warn`, this line is written to stderr:

```
tcap: WARNING: no requests captured for 60s: the app may be idle or the destination IP set may be stale (dst IPs: 240.240.0.16)
```

`dst IPs` is the destination IP set ecapture has reported so far in its
`[ecapture] info dst filter added host=… ip=…` log lines (`none` if it reported none). The
warning repeats every `--idle-warn` while nothing is captured.

This usually means either the target app genuinely has no traffic to `--dst-host`
right now, or `--dst-host` resolved to IPs the app isn't actually using anymore (e.g.
a DNS change since start — `--resolve-interval` controls how fast ecapture catches
up).

### Data integrity under CPU pressure

When `--cpu-limit` throttles the capture, ecapture can deliver a connection's events
out of kernel-timestamp order (`--perf-reorder` only re-sequences within 10ms). For
HTTP/2, tcap uses each event's timestamp (bundled ecapture patch 0003) to
drop, and count, any request whose bytes may have been spliced or misordered, rather
than emit it (see the residual risk below). It refuses to run against an ecapture whose events
lack that timestamp (exit `1`, see above).

The bundled ecapture's patch 0004 also marks the event that ends each hooked write
(`Last:`), numbers each event's chunk within its write (`Seg:`), and names the
connection's previous hooked write (`Prev:`, its timestamp). Since crypto/tls
serialises a connection's writes, the `Prev:` links are the client's byte order on the
wire, and tcap parses an HTTP/2 connection only along that chain:

- A write is parsed only if it directly follows the last one parsed (`Prev:`), that one
  was received whole (every `Seg:`, then `Last:`), and its own chunks arrive in order.
  HTTP/2 frames straddle write boundaries freely (grpc-go, for one, flushes its 32KiB
  write buffer mid-frame); a frame left half-assembled is simply continued by the next
  write on the chain.
- A write that arrives before the one it follows (its `Prev:` not seen yet, or not
  received whole yet) is held, and parsed as soon as the chain reaches it; writes it
  unblocks follow in chain order. A held write waits at most the hold timeout, within
  the hold limits (see "Hold limits").
- Anything else (a missing chunk, a write following one that was dropped, a frame
  header no client sends, a held write that waited too long or a hold limit reached)
  breaks the chain (`chainBreaks`, and `holdBreaks` for the last two): the requests in
  flight on the connection are dropped and counted (`outOfOrder`, or `lost`), and so is
  the write that broke it, if any. Nothing more is parsed until a write is exactly a run
  of well-formed client frame headers from its first byte to its last, and the write
  after it, taken from that first byte, also meets only well-formed frame headers
  (`anchors`; that second write may end mid-frame). Held writes are offered to this in
  write order, each first waiting the hold timeout for the write before it, which may
  still arrive. A write that arrives after the chain has moved past it (its timestamp
  is below the last write parsed: it comes before all of them on the wire, e.g. a
  write delivered late) is dropped without breaking the chain. Writes dropped are
  counted in `writeDrops`, and requests whose header
  block was in one of them are counted in `lost` when a later request's stream id skips
  theirs (or, after the last one, show up in `uncountableTails`). A connection first
  seen mid-stream starts the same way. The connection's first write (`Prev:0`, the
  HTTP/2 preface) arriving after later writes were parsed is dropped without breaking
  the chain: it comes before all of them on the wire.
- A write reported twice (ecapture's write probe fires again when the goroutine's stack
  grows and the hooked function restarts) is never parsed twice. If the original was
  whole frames the copy is discarded, and a request it carried only body data for is
  dropped and counted in `lost`, in case the copy was a genuine identical write; if the
  original ended mid-frame, that ambiguity decides where every later frame starts, so it
  breaks the chain.

tcap refuses to run against an ecapture whose events lack these fields (exit `1`, see
above): without them a write ending exactly on a 16KiB event boundary cannot be told
from a cut one. The bundled ecapture's patch 0005 makes ecapture read and forward every
event still in its perf buffers when it stops, instead of discarding them.

**Residual risk, HTTP/2 re-alignment:** whether a write starts on a frame boundary is
checked, not known. A write that starts mid-frame is mistaken for one only if its bytes
happen to split into plausible client frame headers ending exactly at its last byte
(about one in 80,000 cut writes in the adapter's randomized test: two empty DATA
frames, which is what zero-valued protobuf fixed64 fields look like) *and* the write
after it, which then really continues the body the first one was cut from, also reads
as plausible frame headers from the fake boundary on (rare: about 2% per frame header
on protobuf-like bytes, far less on random bytes while the connection's stream ids
bound the check). It also needs the connection to be re-aligning at that moment (after
a lost or long-delayed write, or on a connection first seen mid-stream). A mistaken
write is not harmless in general: if a request body embeds complete client HTTP/2
frames that exactly fill a hooked write and that write is mistaken, tcap parses those
frames as real: a fake HEADERS frame is emitted as a request nobody sent, and a fake
header block that adds HPACK table entries corrupts that connection's decoder, so later
*real* requests on the connection can be emitted with another request's `Host` or
header values (every record check passes; nothing is counted). The check of the write
after it does not help when the embedded frames end exactly where the real frame
carrying them ends (the very end of a body or a DATA frame), with a write boundary
exactly where they begin: the next write then really starts a frame and passes. On a
connection first seen mid-stream, before any stream id is known, the successor check is
weaker (no stream-id bound: about 0.3% per header on random bytes).

Bundled ecapture patches (on top of upstream v2.12.0; see "The ecapture fork" under
"Build"): 0001 static `--dst` filter, 0002 `--dst-host` filter with re-resolution, 0003
event timestamps (`TS:`), 0004 write boundaries (`Last:`, `Seg:`, `Prev:`), 0005 drain
the perf readers on stop, 0006 the `ecapture tcp` module (the plain source).

**HTTP/1.1 is experimental.** Its reassembly cannot yet re-sequence a request's writes
delivered out of order, so under CPU throttling an HTTP/1.1 request body may be wrong.
The first HTTP/1.1 connection prints, once:

```
tcap: WARNING: HTTP/1.1 capture is experimental: under CPU throttling request bodies may be wrong
```

Planned fix: use the `Prev:` write sequence (see above) for HTTP/1.1 as well; today
only the HTTP/2 path relies on it.

For HTTP/2, a chunk missing from a write (a failed `bpf_probe_read` skips its event) or
seen before an earlier chunk of its write is detected from `Seg:` (a chain break). A
lost perf sample is reported by ecapture; on an HTTP/2 connection with `Seg:`/`Prev:`
the chain already reveals any event it lost before anything after it is parsed, and
every other connection has its requests in flight dropped and counted.

**Residual risk, HTTP/1.1:** its reassembly does not use `Seg:`/`Prev:` yet, so a write
whose middle chunk never arrives can't be detected there. If the remaining bytes still
parse and match the request's `content-length`, that request can be emitted with a
silently corrupted body.

## Security model

The debug container shares the target pod's network namespace (and, with
`kubectl debug --target`, its PID namespace), so any process in the pod can reach a
loopback port. tcap treats every hop between its own processes as untrusted:

- **One child.** tcap starts a single child process, ecapture, on both sources. No gor
  process runs (the image holds no gor), so captured requests leave tcap only through
  its own `--output` sinks.
- **Loopback only.** tcap's one listener, ecapture's event stream (`--ecapture-port`,
  on both sources), binds `127.0.0.1`.
- **Peer-verified listener.** That listener accepts a connection only if the socket's
  other end is held by the ecapture child tcap itself started: the peer socket's inode is looked up in procfs (`net/tcp{,6}`) and
  searched for in that child's fd table. Any other connection is closed before a byte is
  read and counted in `foreignConns`. The check needs Linux procfs; on other platforms
  the first connection is accepted, with a one-time warning, and `foreignConns` stays `0`.
- **Sinks only dial out.** No output opens a listener: the file sink writes local files
  and the kafka sink connects out to the brokers named in its URL. Credentials come only
  from environment variables (`TCAP_KAFKA_SASL_USER`, `TCAP_KAFKA_SASL_PASSWORD`): a
  credential in the URL (`user:pass@host`), or an environment-only parameter given in
  the URL, is refused, so the startup `tcap: output <url>` lines and every error show the
  URL as given and never a secret. `sasl=` is refused without `tls=1`.
- **Credential headers stripped.** The adapter drops these headers (any case, HTTP/2
  and HTTP/1.1, both sources) before a record is rendered, and counts each request that
  had at least one in the adapter's `AuthRedacted` counter:
  - `authorization`: the request's own credential (a Bearer/Basic token, or an AWS
    SigV4 signature).
  - `proxy-authorization`: a credential for an HTTP proxy on the path.
  - `x-amz-security-token`: the STS session token sent on every SigV4 request signed
    with temporary credentials (DynamoDB, S3, SQS, STS, ...); with the access key id it
    is a usable credential until it expires.

  Add more with `--strip-header` (repeatable), e.g. `--strip-header x-api-key`; it adds
  to this list and never replaces it. The startup log prints the effective list, names
  only (`tcap: stripHeaders=authorization,proxy-authorization,x-amz-security-token`).
  `tcap validate` reports any default-list header that got through
  (`HasCredentialHeader`; `HasAuthorization` is a deprecated alias with the same value,
  kept for one release). `tcap-decode` drops the three default credential headers again,
  and the jsonl encoder refuses a record carrying one, both defensively. The
  replayer must inject its own credentials; SigV4 traffic also needs re-signing (the
  replayer must sign each request, not copy the captured signature headers).
  **Nothing else is redacted:** cookies, API-key headers you did not name, query
  strings and request bodies are kept as captured. Treat captured files and topics as
  sensitive data and follow your data-classification policy.
- **Destination authority guard.** On the TLS source with `--dst-host`, tcap drops
  every request whose `Host`/`:authority` is not `--dst-host` or an `--allow-authority`
  name (counted in `authMismatch`). `--allow-authority` only adds names: the guard still
  refuses everything not named, so a shared IP never leaks another service's requests.
- **No captured data in logs.** The stdout sink is refused unless `--allow-stdout-output`
  is passed, and a file output cannot point at a device or a `/proc`/`/sys` path.
  ecapture's own log lines go to tcap's stderr; its events go only to tcap's listener.
  tcap's own log lines carry counts, ports, PIDs, destination IPs and the output URLs,
  never request contents.
- **Self limits.** Before starting any child, tcap sets its own `oom_score_adj` to
  `1000` (it is killed before the app under memory pressure), checks that its own
  cgroup (the debug container's) is not the target's, checks that the pod has at least
  `--mem-limit` + 256MiB free, and writes `--cpu-limit`/`--mem-limit` into its own
  cgroup, which its children inherit. Any failure refuses the run (exit `2`) unless
  `--allow-unlimited`. A missing target cgroup is refused even then: ecapture would
  otherwise disable its cgroup filter and capture every cgroup on the node.

## Operating notes

Before running against a live pod, check your cluster's admission policy allows a
`--profile=sysadmin` debug container, get data-classification/security sign-off before
capturing production traffic (credential headers are always stripped, but bodies and
other headers are kept), and confirm the *actual* destination host/IPs the target app is
using (not just the one you expect — an Istio-fronted host resolves to a stable VIP).
See your team's internal runbook for the cluster-specific commands, image reference, and
monitoring dashboards.

### Stop and clean up

- **Interactive:** Ctrl-C. Only `tcap` gets the signal. It stops the capture child (ecapture,
  on either source, with SIGINT), lets the adapter drain everything
  already captured into the outputs, then closes the outputs, which flushes them (the file
  sink's buffer, the kafka sink's buffered records). SIGTERM and SIGHUP (e.g. a dropped `-it`
  session) do the same.
- **Timeouts.** ecapture gets 10s to exit after SIGINT; past that, its whole process group
  is SIGKILLed. The adapter then gets 10s to drain. If it is still
  running after that -- stuck reading, or stuck writing to an output (a back-pressured Kafka
  output waiting for buffer space) -- tcap cancels the pending output writes and closes the
  capture connection, waits up to 10s more, and the run exits `1`, since records may be lost.
  Closing the outputs gets 10s: an output whose close fails, or is still flushing then, is
  reported as `tcap: sink close: <err>` and the run exits `1`. So does a stop after which
  any output reports records it accepted but never delivered (`sinkErrors` > 0:
  `tcap: <n> records were not delivered by the sinks (see sinkErrors)`).
- **Detached** (launched without `-it`):
  `kubectl exec -n <ns> <pod> -c <container> -- pkill -INT -x tcap`.
- **Leftover container:** the ephemeral container stays in the pod spec, stopped, until the pod is
  replaced. It holds no resources once it has exited.

### Known limits

- **Requests only.** Responses are not captured, on either source.
- **Mid-connection attach.** Headers sent before the capture attached are unknown. The first
  requests on each existing connection are either `partial`, when the method or path is unknown, or
  emitted without the header fields that couldn't be decoded (counted in `hdrUnknown`).
  If you replay to OpenSearch, set or check `Content-Type` on the replay side, or
  OpenSearch may reject those requests.
- **Streaming gRPC.** A request is emitted when its stream ends (`END_STREAM`). A unary
  or server-streaming call is emitted as soon as it is sent; a client-streaming or
  bidirectional-streaming call is emitted only when the client closes its side, as one
  record holding every message it sent (`tcap-decode` writes one line per message). A
  stream still open when the capture stops is counted in `lost`, never emitted.
- **Go TLS clients only (TLS source).** ecapture's `gotls` probe hooks Go's `crypto/tls`.
  A TLS client written in another language (OpenSSL, BoringSSL, a JVM, ...) is not
  captured. Expect either ecapture failing to attach (tcap exits `1` with ecapture's
  output) or `emitted=0` with the idle warning; which one has not been verified on a
  real non-Go target yet. Support needs an ecapture OpenSSL module, which tcap does not
  drive yet. Cleartext traffic from any language can use the
  plain source.
- **gor cannot replay gRPC.** Its HTTP output speaks HTTP/1.1. Decode the capture with
  `tcap-decode` and replay with a gRPC tool such as ghz or k6 (see "Replaying gRPC").
- **Destination IPs.** They are re-resolved every `--resolve-interval` (60s). New IPs are added and
  old ones are never removed.
- **HTTP/1.1 is experimental** (see above): its reassembly does not use `Seg:`/`Prev:`
  yet, so a body cut by a lost chunk can be emitted if the rest still matches
  `Content-Length` (see "Residual risk, HTTP/1.1").
- **Plain source: kernel-buffer I/O is invisible.** `sendfile`/`splice` sends,
  `splice`/zero-copy receives, sockmap- or kTLS-managed sockets and TCP Fast Open data
  are not captured, and tcap is not told about the gap (see "What it cannot see" under
  "Plain source"). It needs Linux >= 5.5 with BTF.
- **HTTP/2 re-alignment can be fooled**, rarely, by request bodies that embed complete
  client HTTP/2 frames; see "Residual risk, HTTP/2 re-alignment" for when, and what it
  can corrupt without being counted.
- **Very low CPU limits lose most requests, honestly.** At `--cpu-limit 0.1` ecapture
  falls behind, held writes time out (`holdBreaks`), and each chain break restarts that
  connection's HPACK decoder, so the requests after it become `partial` until the client
  re-sends its headers as literals. In a gRPC benchmark of 200 requests, 11 to 14 were
  emitted at 0.1 CPU against 196 to 200 at the default 0.5; the rest were counted
  (`partial`, `lost`, `outOfOrder`, with a few in `uncountableTails`), none emitted
  corrupt. Watch `holdBreaks` and `partial`, and raise `--cpu-limit` if the pod has room.
- **Reorder buffer.** An HTTP/2 write that arrives before the one it follows is held
  within the hold limits (see "Hold limits"). After a re-alignment, the write that
  re-aligns a connection is only parsed once the write after it has arrived too: if that
  is the last write before the connection goes quiet, it waits for the next one, and if
  none comes it is dropped when capture ends (or a hold limit forces it out), counted in
  `uncountableTails` if it carried a request. A connection's first
  event that doesn't look like the start of an HTTP/2 frame or HTTP/1.1 request is
  dropped before any of this (as before), which breaks that connection's chain early.
- **Same binary, other pods on the node.** Other pods running the same binary on the same node also
  take the uprobe trap, which is a small CPU cost. Their traffic is filtered out in the kernel by
  cgroup.

## `validate`

```sh
./tcap validate [--bodies json|none] <file>...
```

Reads one or more goreplay record files written by a capture run (the
`<stem>_<N><ext>` chunk files a file output writes without `append=1` are picked up
automatically alongside each named file: name the path given to `--output` to read every
chunk, or one chunk to read just that one) and checks them: every record is a
request, `Content-Length` matches the body, no credential header (`Authorization`,
`Proxy-Authorization`, `X-Amz-Security-Token`) leaked through,
and (unless `--bodies none`) every body is valid JSON or NDJSON. Prints a report and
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

`--bodies json` (the default) suits JSON APIs. For gRPC or any other binary body, use
`--bodies none`, or every record counts as `BadBody`. Exit `2` on a usage error or an
unreadable file. A named file that doesn't exist is not an error by itself (it adds no
records), but a run that read no records at all fails (`Records: 0`, exit `1`).
`tcap validate --help` (or `-h`) prints its usage to stdout and exits `0`:

```
Usage:
  tcap validate [--bodies json|none] <file>...

Checks goreplay record files from a capture run: every record is a request,
Content-Length matches the body, no credential header (Authorization,
Proxy-Authorization, X-Amz-Security-Token) got through, and (with --bodies json) every
body is JSON or NDJSON. gor's <stem>_<N><ext> chunk files are
picked up alongside each named file. Exit 0 if everything checked out, 1 otherwise,
2 on a usage error or an unreadable file.

Flags:
  --bodies json|none
    	body check: json (JSON or NDJSON bodies) or none (any body, e.g. gRPC) (default json)
```

## `tcap-decode`

`tcap-decode` decodes captured gRPC requests offline into JSON lines, using the
service's `.proto` files at runtime. It is a separate binary from `tcap` (the capture
binary never links the decoder's dependencies), shipped in the image at
`/opt/tcap/tcap-decode` with the well-known protos at `/opt/tcap/well-known`, and also
left in `dist/<arch>/` by the build. Run it in the capture's debug container, or on any
machine with Docker:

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

The image is built for one CPU architecture. On a laptop of another architecture, add
`--platform linux/<arch>` (the image's) to `docker run`: it runs under emulation, which
is slower but fine for an offline decode. Neither form needs network access: the
bundled well-known protos are used.

- **`--in`** is a file or a glob. Unlike `tcap validate`, it does not find gor's
  `<stem>_<N><ext>` chunk files by itself: use a glob such as `'capture*.gor'`.
- **`--from records`** (default) reads goreplay request records as tcap renders them:
  files from a gor-format file output, or records dumped from a Kafka topic in the same
  format. **`--from raw`** reads legacy gor binary dumps (raw TCP payload of h2c
  connections, one gor record per captured message, as gor's binary mode wrote them): it
  sorts each connection's records by their timestamp and runs them through the adapter,
  so the same drop rules and default credential-header stripping apply. It exists only
  for such old dumps; tcap itself no longer produces them.
- **`--proto-path`** is searched recursively for `.proto` files. Imports are resolved
  from the directory's *parent*: with `--proto-path ./proto`, a file imports
  `proto/foo/bar.proto`.
- **`--well-known-path`**: the directory for `google/api`, `google/protobuf` and
  `validate` imports. If set to an existing directory, it is used as is (an empty one is
  fine if your protos import none of them). If unset, a `well-known/` directory next to
  the `tcap-decode` binary is used when there is one (the image ships one, so in the
  image the log says `using well-known protos from /opt/tcap/well-known`); otherwise,
  and whenever the flag names a directory that doesn't exist, the files are downloaded
  from GitHub into `/tmp/well-known-protos` (the URLs are logged).
- **`--max-message-bytes`** (default 64 MiB) bounds each gRPC message after
  decompression. gzip and snappy are detected by their magic bytes; a message that would
  decompress past the limit is counted as `decompressErr` and skipped, never allocated.

Output is one JSON object per gRPC message (a client-streaming request with N messages
gives N lines, sharing the record's timestamp and headers):

```json
{"timestamp":1764576000123456789,"method":"echobench.Echo/Call","headers":{"Content-Length":"19","Host":"localhost:6060","content-type":"application/grpc","te":"trailers"},"request":{"id":"req-1","payload":"aGVsbG8="}}
```

- `timestamp`: when tcap first saw the request, in Unix nanoseconds (the record's own
  timestamp).
- `method`: the request's `:path` without its leading `/`.
- `headers`: the request headers as rendered in the record, minus the credential headers
  (`Authorization`, `Proxy-Authorization`, `X-Amz-Security-Token`).
  HTTP/2 header names stay lowercase; `Host` (from `:authority`) and `Content-Length`
  (the reassembled body's length) are added by tcap when it renders the record.
- `request`: the message, decoded with the method's input type and marshalled as JSON
  (protobuf JSON mapping: `bytes` fields are base64).

At the end, one summary line goes to stderr:

```
decoded=200 skipped=0 badEnvelope=0 unknownMethod=0 decompressErr=0
```

- `decoded`: messages written.
- `skipped`: records that aren't requests or don't parse as one, and messages whose
  protobuf failed to decode.
- `badEnvelope`: records whose body isn't an exact run of gRPC message envelopes.
- `unknownMethod`: messages whose `:path` matches no method in the loaded protos.
- `decompressErr`: compressed messages that no codec could decompress, or that exceeded
  `--max-message-bytes`.

`tcap-decode --help` (or `-h`) prints the usage to stdout and exits `0`.

Exit codes: `0` success, or `--help`/`-h`; `1` nothing decoded from a non-empty input, or writing `--out`
failed (it stops at once); `2` a usage or setup error (bad flags, a bad glob pattern, an
`--in` that matches no file, an input file that can't be opened, the protos or
well-known protos failed to load). An `--in` that matches no file prints
`tcap-decode: --in "<pattern>" matched no files` to stderr, with no summary line.

### Replaying gRPC

`gor` cannot replay gRPC: its HTTP output speaks HTTP/1.1. Replay the decoded JSONL
with a gRPC load tool instead, for example [ghz](https://ghz.sh) or
[k6](https://k6.io)'s gRPC module, giving it the same `.proto` files, the `method`, and
the `request` objects as call data.

## Build

```sh
./build.sh [amd64|arm64]        # default amd64; never pushes
```

`build.sh` gets `ecapture` (by default the ecapture fork's release binary, checked
against a pinned sha256; see "Where ecapture comes from" below), builds `tcap` and
`tcap-decode` on the host with `GO_TOOLCHAIN` from `deps.env`, writes everything to
`dist/<arch>/`, and builds a local image from `Dockerfile` (see "What the image
contains"). Every `docker` call passes `--platform linux/<arch>`. The image has no
entrypoint, since `kubectl debug -- <cmd>` always sets the command (the default `CMD` is
`./tcap --help`, which prints the usage and flag defaults). The tag defaults to
`<yyyymmdd>-v1` (`-arm64-local` appended for arm64); the image is
`traffic-capture:<tag>` unless `REGISTRY` is set.

One `Dockerfile` serves both arches. The build context is `dist/` (not `dist/<arch>/`),
and `ARG TARGETARCH` selects `dist/<arch>/`. `docker buildx` sets `TARGETARCH` from
`--platform`; `build.sh` also passes `--build-arg TARGETARCH=<arch>`, so a plain
`docker build` works the same way. `build.sh` writes `dist/.dockerignore`, an allowlist
of the files the `Dockerfile` copies, so the `src/` and `release/` caches and the
release archives are not sent as build context (about 70 MB for one arch).

`SKIP_DOCKER=1` stops after `dist/<arch>/VERSIONS` is written: there is no image build.
This is for CI, which runs `build.sh` once per arch with `SKIP_DOCKER=1` and then builds
the multi-arch image itself from `dist/`, for example
`docker buildx build --platform linux/amd64,linux/arm64 -f Dockerfile dist/`. The
`ecapture -v` step still runs ecapture in a throwaway `linux/<arch>` container, so the
host needs docker (and emulation, for the other arch) even with `SKIP_DOCKER=1`.

### What the image contains

`debian:bookworm-slim` plus `ca-certificates` (system roots, for a kafka output with
`tls=1` and no `ca=`) and `procps` (`ps`, `pkill`), and in `/opt/tcap`:

| Path | What |
|---|---|
| `ecapture` | The patched ecapture: by default the fork's release binary (see "Where ecapture comes from" and "The ecapture fork"); static, libpcap linked in |
| `tcap` | The capture supervisor; static (`CGO_ENABLED=0`) |
| `tcap-decode` | The offline gRPC decoder; static (`CGO_ENABLED=0`) |
| `well-known/` | The well-known protos `tcap-decode` imports, downloaded at build time by `tcap-decode --fetch-well-known <dir>` (a maintenance flag that is not in `--help`; the build fails if any file is missing) |
| `VERSIONS` | What was built, from what (see below) |

There is no `gor` and no libpcap package: tcap runs no gor process, and replay runs
outside the image (see "Replay with goreplay"). `test/local-e2e.sh` checks this
(`image_has_no_gor`).

Settings come from the environment, or from a file named by `BUILD_ENV` (copy
`build.env.example` to `build.env`, which is gitignored, and keep real values there):

| Variable | Default | Meaning |
|---|---|---|
| `REGISTRY` | (empty) | Registry host; when set, the image is `$REGISTRY/$IMAGE_REPO:<tag>` |
| `IMAGE_REPO` | `traffic-capture` | Repository within the registry |
| `TAG` | `<yyyymmdd>-v1` | Image tag |
| `GOPROXY` | `https://proxy.golang.org` | Go module proxy for the Go builds (and the build-time `go run` that fetches the well-known protos). `GOSUMDB` is left at its default. |
| `ECAPTURE_BIN` | (unset) | A prebuilt ecapture binary for `<arch>` to copy instead of building or downloading one |
| `ECAPTURE_SRC` | (unset) | Local ecapture source tree: dev mode, see below |
| `ECAPTURE_BUILD_FROM_SOURCE` | (unset) | `1`: pinned mode, clone and compile the fork at `deps.env`'s `ECAPTURE_REF`/`ECAPTURE_SHA` instead of downloading the release |
| `ECAPTURE_RELEASE` | from `deps.env` | The fork release that release mode downloads, e.g. `v2.12.0-tcap.1` |
| `ECAPTURE_RELEASE_SHA256_AMD64`, `ECAPTURE_RELEASE_SHA256_ARM64` | from `deps.env` | The expected sha256 of each arch's release tarball (from the release's `checksum-<release>.txt`). A mismatch, or an empty value, stops the build |
| `ECAPTURE_RELEASE_BASE` | `https://github.com/sumanthkumarc/ecapture/releases/download` (`ECAPTURE_REPO` without `.git`, plus `/releases/download`) | Where release mode downloads `<base>/<release>/<tarball>` from; can point at a mirror of the release assets with the same layout. The value is recorded in `VERSIONS` (`from=`), which ends up in the image and the release archives, so a private mirror's hostname becomes visible there |
| `SKIP_DOCKER` | (unset) | `1`: stop after writing `VERSIONS`, with no image build (for CI's buildx build) |

For `ECAPTURE_RELEASE` and the two `ECAPTURE_RELEASE_SHA256_*` values, a value already
set in the environment (or in `BUILD_ENV`) wins over `deps.env`; a value set but empty
counts as empty and is refused.

### Where ecapture comes from

`build.sh` takes `ecapture` from the first of these that applies:

1. **Prebuilt** (`ECAPTURE_BIN=<file>`): copy that file. Nothing is built or
   downloaded. `VERSIONS` records `ecapture: prebuilt from <path>`.
2. **Dev mode** (`ECAPTURE_SRC=<dir>`): build the working tree exactly
   as it is on disk, uncommitted changes included. `VERSIONS` records
   `<dir> <HEAD sha> dirty-diff-sha256=<sha256 of git diff HEAD>`, so the build can be
   traced to a commit plus an exact diff. Untracked files are built but are not part of
   that diff or its hash: `git add -N` new source files first.
3. **Pinned mode** (`ECAPTURE_BUILD_FROM_SOURCE=1`): clone `deps.env`'s `ECAPTURE_REPO`
   at `ECAPTURE_REF` and refuse to build unless the clone's `HEAD` equals
   `ECAPTURE_SHA`. `deps.env` pins the commit the release was cut from, so this
   compiles the same source that release mode downloads. The bytes differ: this build
   (`make build_core`) embeds CO-RE bytecode only, while the release binary also embeds
   non-CO-RE bytecode (see "Kernel requirements" near the top).
4. **Release mode** (the default, none of the above set): download
   `<ECAPTURE_RELEASE_BASE>/<ECAPTURE_RELEASE>/ecapture-<ECAPTURE_RELEASE>-linux-<arch>.tar.gz`
   with `curl` (or `wget`) into `dist/<arch>/release/`, and compare its sha256 with
   `ECAPTURE_RELEASE_SHA256_<AMD64|ARM64>` from `deps.env`. On a mismatch, or when the
   pin is empty, the build stops (exit `1`) before anything else is built; the message
   names the expected and the actual sha256. A cached tarball whose sha256 matches is
   reused, not downloaded again. Only the `ecapture` file is extracted from the
   tarball. Nothing is cloned or compiled.

Release mode checks that the tarball is byte for byte the one the pin names. It does
not check how that tarball was built: that trust rests on the fork's release workflow,
and on who can push tags to the fork.

Dev and pinned mode compile ecapture in a Linux container with
`ecapture/build-ecapture.sh`, which also runs the fork's `internal/probe/gotls` and
`cli/cmd` tests.

```sh
# default: the fork release pinned in deps.env
BUILD_ENV=build.env ./build.sh arm64
# compile the same commit from source
ECAPTURE_BUILD_FROM_SOURCE=1 BUILD_ENV=build.env ./build.sh arm64
# a local checkout of the fork
ECAPTURE_SRC=$HOME/src/ecapture BUILD_ENV=build.env ./build.sh arm64
```

`VERSIONS` also records the build time, this repo's commit (`+dirty` if modified), the
sha256 of `ecapture`, `tcap` and `tcap-decode`, a `well-known sha256=<hash>` line for the
bundled protos, and the output of `ecapture -v`. `tcap` and `tcap-decode` have no version
flag: this repo's commit and their sha256 identify them. The layout:

```
built: <UTC time> arch=<arch> traffic-capture-commit=<short sha>[+dirty]
ecapture: release=<release> tarball=<tarball> sha256=<hash> from=<base> (release mode)
          (or: ecapture: repo=<repo> ref=<ref> sha=<sha> (pinned mode))
          (or: ecapture: <dir> <HEAD sha> dirty-diff-sha256=<hash> (dev mode))
          (or: ecapture: prebuilt from <path>)
tcap module: go <go.mod version>, GOTOOLCHAIN=<GO_TOOLCHAIN>
binaries:
  ecapture sha256=<hash>
  tcap sha256=<hash>
  tcap-decode sha256=<hash>
well-known sha256=<hash>
--- ecapture -v ---
<ecapture -v output>
```

The protos are fetched from upstream branches at build time, so two builds can bundle
different content; the `well-known` hash tells them apart. It is the sha256 of the `shasum -a 256` output for every file under
`well-known/`, in byte-sorted path order (reproduce it with `cd well-known && find . -type
f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256`; `sha256sum` in place of `shasum -a 256` gives the same result).

### Release archives

`test/package-release.sh <tag>` packages what `build.sh` left in `dist/`. For each arch
directory with a full build, it writes `dist/traffic-capture-<tag>-linux-<arch>.tar.gz`,
with one top-level directory `traffic-capture-<tag>-linux-<arch>/` that holds `tcap`,
`tcap-decode`, `VERSIONS`, `well-known/`, `LICENSE`, `NOTICE` and `README.md`. It then
writes `dist/checksum-<tag>.txt`, the `shasum -a 256` of each archive with file names
only (check it with `shasum -a 256 -c checksum-<tag>.txt`). The archives do not hold
`ecapture`: that binary is the fork release's own asset, and the image carries it.

```sh
# what a CI release job runs, before its buildx build
SKIP_DOCKER=1 ./build.sh amd64
SKIP_DOCKER=1 ./build.sh arm64
test/package-release.sh <tag>
```

### Releases

A release is a GitHub release whose tag is `vX.Y.Z` (semver). CI
(`.github/workflows/ci.yml`) runs `gofmt`, `go vet`, `go test` and a shell syntax check
on every push to `main` and every pull request. Publishing a release whose tag starts
with `v` runs `.github/workflows/release.yml`. A draft release does not run it: the
workflow starts only when the release is published. The workflow publishes:

- The image `ghcr.io/<owner>/traffic-capture:<tag>`, multi-arch (`linux/amd64` and
  `linux/arm64`, one manifest list, no provenance attestation).
- These assets, uploaded to the release: `traffic-capture-<tag>-linux-amd64.tar.gz` and
  `traffic-capture-<tag>-linux-arm64.tar.gz` (each holds `tcap`, `tcap-decode`,
  `VERSIONS`, `well-known/`, `LICENSE`, `NOTICE` and `README.md`; see "Release
  archives"), `checksum-<tag>.txt`, and `images-<tag>.txt`.

`:latest` moves only for a release that is not a pre-release. A release is a
pre-release when you mark it so in the GitHub UI ("Set as a pre-release"), or when its
tag has a `-` suffix (for example `v0.1.0-rc1`). So marking a release as a pre-release
leaves `:latest` untouched. A manual re-run moves `:latest` only when you set its
`move_latest` input, so re-running an older tag does not move `:latest` back to it.
Clearing the pre-release flag on an existing release fires GitHub's `released` event,
not `published`, so it does not run the workflow again; to move `:latest` to that
release, start a manual run with `move_latest=true`.

Everything is tagged with, and links back to, the release. The image is tagged `<tag>`
and `sha-<first 7 characters of the commit>`. Each platform's image config has the OCI
labels `org.opencontainers.image.version` (the tag), `.revision` (the full commit sha),
`.source` (this repository) and `.url` (the release page). The manifest list has the
same values as annotations, so `docker buildx imagetools inspect` shows them.
`images-<tag>.txt` lists each pushed image reference with its manifest-list digest
(`<image>:<tag>@sha256:...`, one per line). The workflow also adds an "Artifacts (added
by the release workflow)" section at the end of the release notes, with the image, its
digest, the archive names, the commit and a link to the run. A re-run replaces that
section and does not add a second one: the section sits between two HTML comments
(`<!-- tcap-release-artifacts:start -->` and `<!-- tcap-release-artifacts:end -->`),
and only the text between them is replaced. The rest of the notes stays as you wrote it.

The workflow runs `SKIP_DOCKER=1 ./build.sh <arch>` once per arch (release mode, so it
downloads the pinned ecapture fork release and builds nothing from the fork), packages
the archives with `test/package-release.sh <tag>`, and builds the image with
`docker buildx` from `dist/`. It uses only the repository's `GITHUB_TOKEN`.

To cut a release:

1. Make sure CI is green on the commit you want to release.
2. In GitHub, go to Releases, then "Draft a new release".
3. Choose a new tag `vX.Y.Z` on `main`, and write the release notes.
4. Optional: mark it as a pre-release, to keep `:latest` where it is.
5. Click "Publish release". Publishing starts the workflow. The workflow uploads the
   archives, the checksum file and `images-<tag>.txt` to that release, and pushes the
   image.

To run the workflow again for an existing release (for example after a failed run),
start the `release` workflow by hand ("Run workflow") and give it the tag. The release
must already exist; the workflow fails if it finds none. Assets with the same name are
replaced.

To verify a release:

```sh
docker buildx imagetools inspect ghcr.io/<owner>/traffic-capture:<tag>   # lists linux/amd64 and linux/arm64
gh release download <tag> --repo <owner>/traffic-capture
shasum -a 256 -c checksum-<tag>.txt                                     # or sha256sum -c
```

The ghcr package is private when it is first pushed. The owner makes it public in the
package settings on GitHub ("Change visibility").

An internal registry can mirror the image: `docker pull` the ghcr image, `docker tag`
it with the internal name, and `docker push` it there. To copy both platforms, use a
tool that copies the whole manifest list (for example
`docker buildx imagetools create --tag <internal-image>:<tag> ghcr.io/<owner>/traffic-capture:<tag>`),
because `docker pull` fetches only the local platform.

### The ecapture fork

The bundled `ecapture` is upstream ecapture plus six patches, applied in this order:

| Patch | Change |
|---|---|
| 0001 | `--dst` static destination filter, `--write-only`, variable-size perf events |
| 0002 | `--dst-host` destination filter, re-resolved every `--dst-resolve-interval` |
| 0003 | Event timestamp (`TS:`) in each event's text preamble |
| 0004 | Write boundaries: `Last:` (event ends its hooked write), `Seg:` (chunk index within the write), `Prev:` (timestamp of the connection's previous write) |
| 0005 | Drain the perf readers on probe stop or cancel, instead of discarding what they hold |
| 0006 | The `ecapture tcp` module (the plain source) and the dst filter it shares with gotls: `internal/probe/dstfilter`, `internal/probe/tcp`, `cli/cmd/tcp.go`, `cli/cmd/tcp_test.go`, `kern/tcp_kern.c`, `variables.mk` (`TARGETS += kern/tcp`), `internal/factory/probe_factory.go` (`ProbeTypeTCP`) |

tcap checks for 0003 and 0004 at runtime and exits `1` if events lack them. Without
0006, `tcap --source plain` exits `1` when ecapture starts (no `tcp` command).

The fork keeps these patches as one squashed commit on top of upstream `v2.12.0`
(`deps.env`'s `ECAPTURE_SHA`) and publishes it as a GitHub release named
`vX.Y.Z-tcap.N`; the first is `v2.12.0-tcap.1`. Pushing the tag runs the fork's release
workflow, which creates the release with prebuilt binaries:
`ecapture-<release>-linux-<arch>.tar.gz` for amd64 and arm64, and a
`checksum-<release>.txt` with every asset's sha256. `deps.env` pins the release and the
two linux tarballs' sha256 from that file, and release mode refuses any other bytes
(see "Where ecapture comes from"). A new ecapture feature, such as another capture
module, reaches the image by bumping that pin: `ECAPTURE_RELEASE` and the two
`ECAPTURE_RELEASE_SHA256_*` lines (the "How to bump ecapture" comment in `deps.env` has
the steps), then a rebuild and the e2e.

**Upgrading to a new upstream ecapture release:**

1. In the fork, fetch upstream's tags and branch from the new tag:
   `git switch -c gotls/<new-tag> <new-tag>`.
2. Cherry-pick the patch commits from the current branch, in order:
   `git cherry-pick <old-tag>..gotls/<old-tag>`. Conflicts are most likely in
   `kern/gotls_kern.c`, `internal/probe/gotls/` (`event.go`, `config.go`,
   `gotls_probe.go`), `cli/cmd/gotls.go` and `internal/probe/base/base_probe.go`.
3. Build in dev mode (`ECAPTURE_SRC=<fork> ./build.sh <arch>`); `ecapture/build-ecapture.sh`
   runs the fork's `internal/probe/gotls` and `cli/cmd` tests as part of the build.
4. Run `test/local-e2e.sh` and `test/grpc-e2e.sh grpcs` against the new image, and check
   the accounting identity and `foreignConns=0` on the stats line. If upstream changed the
   event text format, tcap's parser (`internal/adapter/event.go`) needs the same change.
5. Squash the patches into one commit, push the branch, and set `ECAPTURE_REF` and
   `ECAPTURE_SHA` in `deps.env` to the release tag you will cut and its commit (pinned
   mode then builds the same commit). Update the version named in this README.
6. Cut a release `vX.Y.Z-tcap.N` on the fork (push only the tag; the workflow creates
   the release), then bump deps.env's release pin and checksums.

### Replay with goreplay

Replay runs on upstream [goreplay](https://github.com/buger/goreplay) (`gor`), outside
this image, reading what tcap wrote: tcap's default `gor` format is goreplay's request
record format, and its file sink names chunks the way gor's `--output-file` does. For
example, on the replay host, with the chunk files of `--output file:///tmp/capture.gor`
copied there:

```sh
gor --input-file 'capture_*.gor' --output-http https://staging.example.com
```

`--input-file` takes a glob, so one flag reads every chunk of a rotated output (a single
chunk, e.g. `capture_0.gor`, works too); gzip-compressed chunks (`.gz`) are read as
such. A kafka output's topic is replayed the same way with `--input-kafka-host` and
`--input-kafka-topic` (tcap writes each message as gor's `--output-kafka` did, for the
`gor` format).

- **Credentials.** Captured requests carry no `Authorization`,
  `Proxy-Authorization` or `X-Amz-Security-Token` header (see "Security model"), so the
  replay must add the target environment's own, e.g.
  `--http-set-header 'Authorization: Bearer <token for staging>'`. Pass that from a
  secret store or an environment variable, not a literal in shell history. SigV4
  endpoints need each request re-signed, which gor's HTTP output does not do: put a
  signing proxy between gor and the endpoint.
- **Missing headers.** Records counted in `hdrUnknown` (a mid-connection attach) may
  lack `Content-Type` or `Host`. If you replay to OpenSearch, set or check `Content-Type`
  on the replay side (see "Known limits").
- **gRPC.** gor's HTTP output speaks HTTP/1.1, so it cannot replay gRPC: see
  "Replaying gRPC".

This project used to build a goreplay fork into the image (ordered-shutdown fixes and
`--input-tcp-auth-file`, for the gor processes tcap once supervised). tcap runs no gor
process any more and the image no longer builds it; upstream gor is enough for replay.

### Tests

`go test ./...` runs the unit, randomized and adversarial reassembly tests (recorded
ecapture fixtures are in `internal/adapter/testdata/`). The end-to-end scripts in `test/`
need Docker and run in a privileged Linux container, from the image passed as `IMAGE=`
(default `traffic-capture:<yyyymmdd>-v1-arm64-local`): `local-e2e.sh` (HTTPS capture
count, isolation from another pod running the same binary, self limits, memory limit,
no leftovers, and `image_has_no_gor`: no `gor` binary, no libpcap package and no gor
line in `VERSIONS`) and `grpc-e2e.sh <mode>`, where mode is one of:

- `grpcs`: gRPC over TLS.
- `h2c`: the plain source, inbound by `--port` with `--target-pid` the server, plus a
  SIGTERM-under-load check.
- `h2c-out`: the plain source on both ends of one h2c flow. An outbound capture by
  `--dst-host` on the client and an inbound one by `--port` on the server run at once;
  each must see every request, and they must agree with each other.
- `h2c-sndbuf`: short writes. The client's tiny `SO_SNDBUF` makes the kernel accept
  only part of each large write, and inbound and outbound captures of that flow must
  still decode exactly what was sent.
- `h2c-kprobe`: `h2c` with `--plain-hook kprobe`: `hooks=kprobe`, tcap's kretprobe
  WARNING once per capture, and every `h2c` criterion otherwise.
- `blocked-readers`: runs `test/blocked-readers.sh` (ecapture tcp alone, 200 threads
  blocked in `read(2)`) on both hook routes: fexit must capture 200 of 200 reads; the
  kprobe count, bounded by the return-slot pool, is printed but not asserted.

Every plain-source mode asserts `hooks=$EXPECT_HOOKS` on each capture's final stats line
(default `fexit`, which the local 7.2 arm64 VM supports; `h2c-kprobe` expects `kprobe`)
and prints the values seen on a `HOOKS:` line before `RESULT:`.
Every mode except `grpcs` needs BTF in the container's kernel.
`TCAP_CPU_LIMIT=<cores>` runs a throttled capture.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The container image
bundles a binary of [ecapture](https://github.com/gojue/ecapture) (Apache License 2.0),
built from [the fork](https://github.com/sumanthkumarc/ecapture) described under "The
ecapture fork". Replay uses upstream [goreplay](https://github.com/buger/goreplay), which
is not part of this repository or its image.
