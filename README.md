# traffic-capture

Two binaries:

- **`tcap`**, run from inside a `kubectl debug` sysadmin container,
  captures a target application's *requests* and writes them to its
  output sinks (`--output`: local files, a Kafka topic, or stdout). It
  reassembles HTTP/2 (including gRPC) and HTTP/1.1 requests in-process,
  strips credential headers, and writes each request as a
  [goreplay](https://github.com/buger/goreplay) request record
  (`--format gor`, the default) or as one JSON line (`--format jsonl`).
- **`tcap-decode`**, run offline (it ships in the same image), turns
  captured gRPC request records into JSON lines, using the service's
  `.proto` files at runtime (no code generation). See
  [`tcap-decode`](docs/reference/cli.md#tcap-decode) in the reference.

`tcap` has two capture sources:

| `--source` | What it captures | How |
|---|---|---|
| `tls` (default) | A **Go** client's outgoing HTTPS (HTTP/2, gRPC, HTTP/1.1) to one destination host | A patched `ecapture` hooks the Go binary's `crypto/tls` writes with eBPF uprobes, filtered in the kernel by the target's cgroup and the destination IPs |
| `plain` | Cleartext HTTP/1.1 or h2c (e.g. gRPC), any language: requests arriving on the target's own listening port (`--port`) and/or sent to a destination (`--dst-host`/`--dst-ip`) | The patched `ecapture tcp` hooks the kernel's `tcp_sendmsg`/`tcp_recvmsg`, filtered in the kernel by the target's cgroup and the destination or the local port (Linux >= 5.5 with BTF). See [docs/reference/internals.md](docs/reference/internals.md#plain-source) |

Both sources feed the same in-process reassembly, so the stats line, the
drop rules and credential-header stripping are the same. A request that
may be corrupt is dropped and counted, never emitted. Kernel version and
BTF requirements, and other deep internals, are in
[docs/reference/internals.md](docs/reference/internals.md).

New to eBPF, kprobes or service-mesh traffic redirection?
[docs/learn/](docs/learn/README.md) explains the concepts behind this
tool from the kernel up, with diagrams and a glossary.

## Usage

```sh
kubectl debug -n <namespace> <pod> -it --profile=sysadmin --target=<app-container> \
  --image=<traffic-capture-image> -- \
  ./tcap --dst-host <host>[:port] --output <url> [--output <url>...]
```

Every `--output` is a sink URL: its scheme picks the destination (`file`,
`kafka`, `stdout`) and its query parameters configure it; see
[Output sinks](#output-sinks). Each record goes to every output.

**Do not use the stdout sink.** In a container, stdout is the log
stream, so captured request data would land in the container logs,
outside the approved sinks. `--output stdout` is refused unless you pass
`--allow-stdout-output`; check your data-classification policy first.

Example: capture requests to an OpenSearch domain into local gor files
(written as `/tmp/capture_0.gor`, `/tmp/capture_1.gor`, ...), with a 10
minute cap:

```sh
./tcap --dst-host vpc-example.es.amazonaws.com --duration 10m \
  --output file:///tmp/capture.gor
```

Example: capture the gRPC (h2c) requests arriving on the target's own
port 6060 into a Kafka topic:

```sh
./tcap --source plain --port 6060 \
  --output 'kafka://broker:9092/captured-requests'
```

## Flags

The most-used flags. Full reference (all flags, exact defaults, edge
cases): [docs/reference/cli.md](docs/reference/cli.md#flags).

| Flag | Meaning |
|---|---|
| `--source` | `tls` (default) or `plain`; which capture mechanism to use. |
| `--dst-host` | Destination host to capture (`host` or `host:port`). |
| `--port` | Plain source: the target's own listening port, for inbound capture. |
| `--output` | **Required, repeatable.** Sink URL: `file://`, `kafka://`, or `stdout`. |
| `--format` | `gor` (default, goreplay-replayable) or `jsonl`. |
| `--duration` | Stop automatically after this long. |
| `--cpu-limit` / `--mem-limit` | Self resource caps (default `0.5` cores / `512Mi`). |
| `--allow-stdout-output` | Required to unlock the stdout sink. |

## Output sinks

Every `--output` is a URL. The scheme picks the sink, query parameters
configure it. Full parameter reference (chunk naming, Kafka SASL/TLS/ack
settings, delivery guarantees):
[docs/reference/cli.md#output-sinks](docs/reference/cli.md#output-sinks).

```sh
./tcap --dst-host api.example.com --output 'file:///data/capture.gor?size-limit=64MB'
./tcap --source plain --port 6060 --output 'kafka://broker:9092/captured-requests?tls=1'
./tcap --dst-host api.example.com --allow-stdout-output --format jsonl --output stdout
```

The `jsonl` format (`--format jsonl` or `?format=jsonl`) writes one JSON
object per line instead of a gor record — handy for k6 or other general
tooling. Schema and a k6 replay script:
[docs/reference/cli.md#jsonl-output-k6-and-general-tooling](docs/reference/cli.md#jsonl-output-k6-and-general-tooling).

## Protocols

tcap auto-detects HTTP/1.1, HTTP/2 and gRPC-over-h2 per connection
(`--proto auto`, the default); pin one with `--proto h1`/`--proto h2`
when you know what the target port speaks. Extending this with a new
registered decoder is a contributor task — see
[AGENTS.md](AGENTS.md#adding-a-protocol-decoder). Detail:
[docs/reference/cli.md#protocols](docs/reference/cli.md#protocols).

## Replaying what you captured

```sh
gor --input-file 'capture_*.gor' --output-http https://replay-target.example.com
```

Captured requests carry no credential headers (see [Security](#security));
the replay must add the target environment's own, and SigV4 endpoints
need re-signing. `gor` cannot replay gRPC — decode with `tcap-decode` and
replay with [ghz](https://ghz.sh) or k6's gRPC module instead; see
[docs/reference/cli.md#replaying-grpc](docs/reference/cli.md#replaying-grpc)
for the full example. Replaying `jsonl` output with k6, and goreplay
replay caveats, are in
[docs/reference/cli.md](docs/reference/cli.md#replaying-with-k6) and
[docs/reference/build-and-image.md](docs/reference/build-and-image.md#replay-with-goreplay).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean stop, or `--help`. |
| `1` | A child process or an output failed; records may not have been delivered. |
| `2` | Refused: a flag/config error, a failed safety check, or an unsupported kernel. |

Full detail, including every sub-case of `1`:
[docs/reference/cli.md#exit-codes](docs/reference/cli.md#exit-codes).

## The stats line

Every `--stats-interval`, tcap writes a stats line to stderr with
counters for throughput, drops, and buffer health (`emitted`, `lost`,
`outOfOrder`, `sinkErrors`, ...). Full field-by-field reference:
[docs/reference/cli.md#the-stats-line](docs/reference/cli.md#the-stats-line).

## Security

tcap's data never leaves the pod except to the `--output` sinks you
declared: it starts one child process, its own listener is loopback-only
and peer-verified, and credential headers (`Authorization`,
`Proxy-Authorization`, `X-Amz-Security-Token`, plus any
`--strip-header`) are stripped before anything is written or sent.
Full mechanics and threat model: [docs/reference/security.md](docs/reference/security.md).

## Operating notes

Before running against a live pod, check your cluster's admission
policy allows a `--profile=sysadmin` debug container, get
data-classification/security sign-off before capturing production
traffic, and confirm the *actual* destination host/IPs the target app is
using.

**Stop and clean up:** Ctrl-C (or SIGTERM/SIGHUP) stops the capture
child, drains captured data into the outputs, then closes them. If
launched without `-it`:
`kubectl exec -n <ns> <pod> -c <container> -- pkill -INT -x tcap`. The
ephemeral container stays in the pod spec, stopped, until the pod is
replaced; it holds no resources once exited.

## Known limits

- **Requests only.** Responses are not captured, on either source.
- **Mid-connection attach.** Headers sent before the capture attached are
  unknown; the first requests on an existing connection may be partial.
- **Go TLS clients only** on the `tls` source. Use `--source plain` for
  non-Go or cleartext traffic.
- **HTTP/1.1 reassembly is experimental**: under CPU throttling, a
  request body may be wrong.

Full list, including CPU-pressure edge cases and their likelihood:
[docs/reference/internals.md#known-limits-detail](docs/reference/internals.md#known-limits-detail).

## `validate`

```sh
./tcap validate [--bodies json|none] <file>...
```

Checks goreplay record files from a capture run: every record is a
request, `Content-Length` matches the body, no credential header leaked
through, and bodies parse as JSON (unless `--bodies none`). Full
reference: [docs/reference/cli.md#validate](docs/reference/cli.md#validate).

## `tcap-decode`

A separate binary (ships in the same image) that decodes captured gRPC
request records into JSON lines offline, using the service's `.proto`
files at runtime. Full flags, usage and output schema:
[docs/reference/cli.md#tcap-decode](docs/reference/cli.md#tcap-decode).

## Building from source

```sh
./build.sh [amd64|arm64]        # default amd64; never pushes
```

See [AGENTS.md](AGENTS.md#build) for build, test, and release
instructions.

## Further reading

- [docs/learn/](docs/learn/README.md) — concepts behind tcap, no kernel
  background needed.
- [docs/reference/](docs/reference/) — the full operator reference.
- [AGENTS.md](AGENTS.md) — building, testing, and contributing.
- [docs/issues/](docs/issues/) — design history and open follow-ups.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The
container image bundles a binary of
[ecapture](https://github.com/gojue/ecapture) (Apache License 2.0), built
from [the fork](https://github.com/sumanthkumarc/ecapture) described in
[AGENTS.md](AGENTS.md#where-ecapture-comes-from). Replay uses upstream
[goreplay](https://github.com/buger/goreplay), which is not part of this
repository or its image.
