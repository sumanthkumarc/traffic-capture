# From events to records

## What this is

This page follows the captured bytes after they leave the kernel.
ecapture turns each hooked call into one or more **events**.
tcap's **adapter** groups events by connection, puts them in order and parses them as HTTP/1.1 or HTTP/2.
It removes credential headers and builds one **record** per request.
An **encoder** turns the record into bytes (gor or JSONL), and a **sink** writes those bytes to a file, stdout or Kafka.
The page also explains the stats counters and the exit codes, because they tell you whether the output is complete.

## Why it matters for tcap

- tcap promises one rule: a request that may be corrupt is dropped and counted, never emitted.
- The adapter enforces that rule. Each counter on the stats line is one reason for a drop.
- The counters add up to the requests seen. If they do not, something is wrong or a known gap applies.
- The record format decides the replay tool: gor for goreplay, JSONL for k6 and other tools.
- The sink decides what happens under pressure. Kafka blocks; it never drops.

## Pipeline overview

```mermaid
flowchart LR
    K["ecapture events (JSON lines on a loopback port)"] --> A1
    subgraph adapter["tcap adapter"]
        A1["order: group by connection, admit by TS, Last, Seg, Prev"] --> A2["decode: detect protocol, parse HTTP/1.1 or HTTP/2 + HPACK, check gRPC envelopes"]
        A2 --> A3["strip: remove credential headers"]
    end
    A3 --> R["record (record.Request)"]
    R --> E["encoder: gor or jsonl"]
    E --> S["sink: file, stdout or kafka"]
```

## The event

ecapture sends each event to tcap as one JSON line.
The payload starts with a text preamble, then the data.
The preamble has the same fields for the TLS and the plain source (`internal/probe/tcp/event.go`, `String`):

```text
PID:<pid>, TID:<tid>, Comm:<comm>, FD:<fd>, Tuple:<tuple>, Type:<WRITE|READ>, Last:<0|1>, Seg:<n>, Prev:<ns>, TS:<ns>, Len:<n>
Data:
<bytes>
```

| Field | Meaning |
|---|---|
| `PID`, `TID` | process id and thread id of the caller |
| `Comm` | the process name, at most 16 bytes |
| `FD` | on the plain source, the low 32 bits of the `struct sock` pointer, not a real file descriptor |
| `Tuple` | local and remote address and port; local to remote for sends, remote to local for receives |
| `Type` | `WRITE` (send) or `READ` (receive) |
| `Last` | `1` on the segment that ends the hooked call |
| `Seg` | the segment's index within its call, from `0` |
| `Prev` | `TS` of the previous call on the same socket, process and direction (`0` if unknown) |
| `TS` | kernel monotonic time of the hooked call, in nanoseconds (plain source: taken when the call returns); every segment of one call has the same value |
| `Len` | the data length of this event |

### Segments

An event carries at most 16 KiB of data.
A larger call becomes several events, called **segments**.
On the plain source a segment never spans two iovecs (application buffers).
So a `writev` of 20 KiB plus 10 KiB gives three segments: 16384, 4096 and 10240 bytes.
A segment that is not the last can therefore be shorter than 16 KiB.
Use `Last` and `Seg` to find call boundaries, never the segment size.

### The connection id

Each event also has a **UUID**, a stable id for one stream of events.
On the plain source it is `tcp:<pid>_<send|recv>_<local ip>:<port>-<remote ip>:<port>`.

- The `send`/`recv` token makes one socket's sends and receives two separate connections in the adapter.
- The 4-tuple is part of it on purpose. The kernel reuses the memory of a closed socket for new sockets. So the `FD` value (from the socket pointer) can repeat for a different connection.
- A new connection has a new local (ephemeral) port, so its UUID differs. Two connections never merge into one stream.

## The adapter

### Grouping by connection

The adapter keeps one state object per UUID.
It creates it on the first event and drops it after a long idle time (events carry no close signal).

### Timestamp admission and ordering

Under CPU pressure ecapture can deliver events out of time order.
The adapter must not glue the wrong bytes together.

- `TS` tells which call an event belongs to.
- `Seg` tells whether a segment is missing or early inside one call.
- `Last` tells that a call is complete.
- `Prev` links each call to the call before it, so the adapter knows the true order of calls on the connection.

HTTP/2 connections use the full chain (`align.go`).
A call is parsed only if it follows the last parsed call and arrived whole.
A call that arrives early is held in a **reorder buffer** until its predecessor arrives, within limits (64 writes and 4 MiB per connection, 32 MiB total, 500 ms).
If the chain breaks, the requests in flight are dropped and counted.
Parsing restarts only at an **anchor**: a call that is exactly whole HTTP/2 frames, confirmed by the call after it.

HTTP/1.1 connections use the older timestamp rules (`order.go`).
They do not use `Prev` yet, so HTTP/1.1 is marked experimental.

### Direction modes

The adapter's direction says which events are requests. tcap picks it from your flags.

| Mode | Plain words | Chosen by |
|---|---|---|
| `write` | the target's own sends are its requests (it is a client) | TLS source; plain source with `--dst-host`/`--dst-ip` |
| `read` | the target's reads on its port are its clients' requests (it is a server) | plain source with `--port` |
| `requests` | both streams are requests, on different connections | plain source with `--port` and `--dst-*` |
| `both` | sends are requests, reads are responses; only registered decoders see reads | not selected by the CLI today |

In `read` mode the adapter treats read events like writes. To the parsers they are the request stream.

### Protocol detection

With `--proto auto` (the default), the adapter decides each connection from its first data:

- The HTTP/2 preface (`PRI * HTTP/2.0`...) or a plausible HTTP/2 frame header means HTTP/2.
- A known method with a space (`GET `, `POST `, `PUT `, `DELETE `, `HEAD `, `PATCH `, `OPTIONS `) means HTTP/1.1.
- Otherwise registered decoders are asked. If none matches, the data is dropped and detection tries the next event.

A connection keeps its protocol for life.
`--proto h1` or `--proto h2` skips detection.

### HTTP/1.1 parsing

- A request is a request line, headers up to a blank line, then a body.
- The body length comes from `Content-Length`, or from `Transfer-Encoding: chunked`.
- A declared body above 16 MiB is rejected.
- Bytes that do not start a request are dropped to **resync** onto the next request boundary (`resyncDrops`).

### HTTP/2 frames and HPACK

- HTTP/2 sends **frames**. Each frame has a 9-byte header: length, type, flags and stream id.
- Each request is a **stream** with an odd id chosen by the client. Many streams share one connection.
- A request is a HEADERS frame (plus CONTINUATION frames), then DATA frames with the body.
- **HPACK** compresses the headers. It has a fixed static table and a **dynamic table**.
- The dynamic table is shared by all streams of the connection. The client adds entries, and later requests refer to them by index.
- So decoding one request's headers can depend on every earlier header block on that connection.

**Mid-connection attach.** tcap often starts while connections already exist.
It never saw the earlier header blocks, so its dynamic table is empty.

- A reference to an unknown entry decodes as unknown.
- A request without a known `:method` or `:path` is counted as `partial`, not emitted.
- A request with other unknown fields is emitted without them and counted in `hdrUnknown`.
- The table fills again as the client sends new literal fields. In the spike, real traffic recovered within about 10 s.
- After any lost header block (`hdrGaps`), the decoder starts over in the same way. An old index could otherwise point at the wrong entry.

### gRPC envelope

gRPC runs on HTTP/2 and sends no `Content-Length`.
Its body is a sequence of **envelopes**: a 1-byte compressed flag, a 4-byte big-endian length, then that many bytes.

The integrity rule (`validGRPCEnvelopes` in `grpc.go`): the body must split into whole envelopes that use it up exactly.
A missing or extra byte fails the check. The request is dropped and counted in `grpcBadEnv` and `lost`.
The adapter never decompresses or interprets the message.

### Credential stripping

Before a record exists, the adapter removes these headers (any case):

- `authorization`
- `proxy-authorization`
- `x-amz-security-token`

`--strip-header <name>` adds more names, for example `--strip-header x-api-key`. It never replaces the default three.
`content-length` and `transfer-encoding` are also removed. The gor encoder writes a fresh `Content-Length` from the body.
The JSONL encoder refuses a request that still carries one of the default three, as a second guard.

## Counting: the accounting identity

Each request the adapter sees the start of is counted once, in exactly one outcome:

```text
emitted + lost + outOfOrder + partial == requests
```

On the TLS source with `--dst-host`, `authMismatch` is a fifth term. On the plain source it is always `0`.
`requests` is an internal count. It is not on the stats line. Compare against what the client sent.
The identity holds when `uncountableTails == 0`.

| Counter | Meaning |
|---|---|
| `emitted` | records every output accepted |
| `partial` | seen but incomplete, usually `:method`/`:path` unknown after a mid-stream attach |
| `lost` | dropped because some bytes were missing |
| `outOfOrder` | dropped because their bytes arrived out of kernel-time order |
| `resyncDrops` | buffered bytes dropped to find a boundary; counts drops, not requests; on HTTP/1.1 the only sign of a hole |
| `uncountableTails` | HTTP/2 connections where a dropped write may have held a request that left no trace |
| `truncated` | events whose declared length exceeded their data; counts events |
| `foreignConns` | connections to tcap's ecapture listener from any process other than its own child, closed at once |
| `sinkErrors` | records an output accepted but could not deliver (Kafka) |

Requests not in any counter: HTTP/2 streams cancelled with `RST_STREAM`, HTTP/1.1 bytes dropped while resyncing, and uncountable tails.

**"Samples lost" tainting.** If the perf buffer overflows, ecapture logs `Perf buffer full, samples lost`.
The tcp module also logs this text when its kernel drop counter (`tcp_drops`) grows.
Lost samples are per CPU, not per connection. So tcap **taints** the in-flight requests on every connection: they are dropped and counted.
HTTP/2 connections on the `Last`/`Seg`/`Prev` chain are the exception. Their chain already shows the missing event before anything after it is parsed.

## Records, encoders and sinks

A **record** (`record.Request`) holds an id (12 random bytes, shown as 24 hex characters), the start time, the source, the protocol, the connection, method, path, authority, headers and body.

### Encoders

**gor** writes goreplay's request format: a header line, an HTTP/1.1 request, then a separator.
HTTP/2 requests are written as HTTP/1.1 text, with `:authority` as `Host`.
An example with a fake id and timestamp:

```text
1 000102030405060708090a0b 1796119200000000000 0
POST /pkg.Svc/Method HTTP/1.1
Host: svc.example:6060
content-type: application/grpc
Content-Length: 7

<7 body bytes>
<separator>
```

- `1` means request. The next fields are the 24-hex id, the start time in Unix nanoseconds, and a latency of `0`.
- The separator is a newline, three monkey emoji (U+1F435, U+1F648, U+1F649) and a newline (`GorPayloadSeparator` in `internal/sink/gor.go`).
- gor encodes HTTP records only.

**jsonl** writes one JSON object per line.
Every line starts with the envelope `ts`, `ts_ns`, `id`, `kind`, `source`, `proto`, `conn`.
An `http` line then has `method`, `path`, `authority`, `headers`, `body` and more (see "JSONL output" in the README).
Other record kinds carry the envelope and one `data` field.

### Sinks

- **file**: `file:///abs/path.gor` writes numbered chunks `<stem>_0<ext>`, `<stem>_1<ext>`, like gor. It starts a new chunk before one would exceed `size-limit` (default 32MB). Numbering continues after the highest existing chunk. `append=1` writes one file instead.
- **stdout**: only with `--allow-stdout-output`. In a container, stdout is the log stream, so captured data would land in the logs.
- **kafka**: one message per record, keyed by the connection id, so one connection stays in order in one partition. `Open` fails fast: within 10 s a broker must answer and the topic must exist. When `max-buffered` records wait for acknowledgement, writes block (back-pressure); nothing is dropped. `sasl` needs `tls=1`, and its secrets come only from environment variables.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | clean stop, every output closed without error |
| `1` | runtime failure or loss: ecapture exited, an output failed to open or close, the adapter stopped with an error, or `sinkErrors > 0` at the end |
| `2` | refused before capture: a flag error, a failed safety check, a missing target cgroup, or (plain source) a kernel without BTF or older than 5.5 |

## Pitfalls

- `emitted` alone says nothing about completeness. Check `lost`, `outOfOrder`, `partial` and `resyncDrops` too.
- A mid-connection attach makes `partial` and `hdrUnknown` rise at the start. This is expected on HTTP/2.
- On HTTP/1.1 a hole can go uncounted if the bytes after it still parse. Treat HTTP/1.1 bodies under CPU pressure with care.
- `FD` on the plain source is not a file descriptor. Do not look it up in `/proc/<pid>/fd`.
- One socket gives two connection ids (`send` and `recv`). Do not expect responses next to requests.
- A slow Kafka cluster slows the capture (back-pressure). It does not drop records, but ecapture's buffers can then fill.
- `stdout` output puts request data in container logs. Check your data-classification policy first.
- `sinkErrors` is final only after shutdown. Read the last stats line.

## Further reading

- [RFC 9113: HTTP/2](https://www.rfc-editor.org/rfc/rfc9113): frames, streams and the connection preface.
- [RFC 7541: HPACK](https://www.rfc-editor.org/rfc/rfc7541): the static and dynamic tables.
- [gRPC over HTTP/2](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md): the length-prefixed message envelope.
- [BPF_MAP_TYPE_PERF_EVENT_ARRAY](https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_PERF_EVENT_ARRAY/): the perf buffer and why samples get lost.
- [goreplay](https://github.com/buger/goreplay): the replay tool for the gor format.
- [Grafana k6](https://grafana.com/docs/k6/latest/): the load tool for JSONL replay.
- [franz-go](https://github.com/twmb/franz-go): the Kafka client the kafka sink uses.
- [ecapture](https://github.com/gojue/ecapture): the upstream project of our fork.
