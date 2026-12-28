# Internals: plain source, data integrity, deep known limits

Deep implementation detail behind the `plain` capture source and tcap's
behavior under CPU pressure. For day-to-day use, see the
[README](../../README.md); for concepts from the kernel up, see
[docs/learn/](../learn/README.md).

## Plain source

`--source plain` captures cleartext HTTP/1.1 or h2c (for example gRPC)
from a program written in any language. tcap runs `ecapture tcp`, the
patched ecapture's TCP module. It hooks the kernel's `tcp_sendmsg` and
`tcp_recvmsg` (fentry/fexit or kprobes, see [Hook modes](#hook-modes)
below) and keeps only sockets owned by processes in the target's cgroup.
It streams each call's bytes to the same in-process adapter as the TLS
source: the same loopback listener and peer check, the same shutdown
order, drop rules and credential-header stripping, and the same stats
line, labelled `source=plain direction=... hooks=...`. `--elf` is
rejected, because there is no binary to instrument.

### Hook modes

ecapture tcp hooks the two functions by one of two routes, chosen by
`--plain-hook` (passed to it as `--hook`):

- **fexit.** An fentry program runs at the function's entry and an fexit
  program at its return, both called by a BPF trampoline the kernel
  installs at the function's ftrace spot. The trampoline keeps no shared
  pool, so a call blocked inside the function holds nothing that other
  calls need.
- **kprobe.** A kprobe at the entry and a kretprobe at the return. A
  kretprobe takes one return slot from a host-wide pool of max(10, 2 ×
  CPUs) at every entry, by every process on the node, and a thread
  blocked in the call holds its slot until the call returns; past the
  pool size the return is skipped silently (see
  [Evicted in-flight calls](#evicted-in-flight-calls) below).

Both routes use the same maps, filters and events. `auto` (the default)
picks fexit when the kernel has BTF, the tracing program type and the
`bpf_get_func_arg`/`bpf_get_func_ret` helpers, and the fexit programs load
and attach; otherwise it falls back to kprobe and says why. `kprobe`
forces the kprobe route; `fexit` forces fexit and fails (ecapture exits
non-zero) when the kernel cannot run it. The floors: the kprobe route
needs Linux >= 5.5 with BTF. The fexit route also needs BPF trampolines
for the architecture (x86-64 >= 5.5, arm64 >= 6.0) and the
`bpf_get_func_arg`/`bpf_get_func_ret` helpers (Linux >= 5.17), so in
practice x86-64 >= 5.17 and arm64 >= 6.0. It also needs `CAP_PERFMON`,
which the privileged debug container has. The local 7.2 arm64 VM and the
6.12 test nodes are above every floor.

ecapture logs the route it attached, which tcap prints after its startup
line as `tcap: plain source: hooks=fexit` or `tcap: plain source:
hooks=kprobe`, and the stats line carries it as `hooks=` (`unknown` until
ecapture has logged it). On the kprobe route ecapture logs `tcp module:
WARNING: kretprobe return slots are limited to max(10, 2*CPUs)=<N> for
the whole host; ... Reason: <reason>` (forwarded as `[ecapture] ...`), and
tcap adds one line:

```
tcap: WARNING: plain source is running on kretprobes; reads may be dropped silently when the host-wide return-slot pool (max(10, 2*CPUs)) is exhausted; see docs/issues/0004
```

When you see it, read the `Reason:`. If it is `--plain-hook kprobe`, drop
the flag. If the kernel lacks a feature, the capture still works, but
reads can go missing whenever many threads on the node block in
`tcp_recvmsg` or `tcp_sendmsg` (blocking-socket servers,
thread-per-connection programs); Go, nginx and other event-loop programs
hold a slot only briefly. Prefer a node with a newer kernel, or treat the
counts as a lower bound. Background:
[`docs/learn/02-ftrace-trampolines-fentry-fexit.md`](../learn/02-ftrace-trampolines-fentry-fexit.md)
and [`docs/issues/0004-tcp-module-follow-ups.md`](../issues/0004-tcp-module-follow-ups.md).

### Inbound, outbound or both

| Flags | ecapture tcp | `direction=` | `--target-pid` |
|---|---|---|---|
| `--port P` (inbound: requests arriving on the target's own listening port) | `--direction recv --local-port P` | `read` (the server's reads are the request stream) | the server |
| `--dst-host`/`--dst-ip` (outbound: requests the target sends to a destination) | `--direction send --dst ...` | `write` | the client |
| both | `--direction both --local-port P --dst ...` | `requests` | a process that is both server and client; otherwise run two tcap sessions |

With both, ecapture tcp captures the inbound and the outbound request
streams on their different connections, and no responses. tcap parses
both as requests. The destination filter (`--dst`/`--dst-host`,
re-resolved every `--resolve-interval`) and the local-port filter run in
the kernel. On this source, tcap's own destination-authority guard and
dst-port filter are off even with `--dst-host`, because ecapture tcp's
events carry no `dst_port` and the kernel filter already enforces the
destination. `authMismatch` is therefore always `0`.

### Through a service-mesh redirect

A sidecar mesh redirects the app's outbound connections to its proxy with
a NAT rule in the netfilter `OUTPUT` chain. NAT rewrites the packets, not
the socket. A packet capture on `lo` sees every outbound call as
`127.0.0.1:<proxy port>`, and the real destination survives only in
connection tracking. ecapture tcp reads the destination from the socket
itself (`struct sock`), which still holds the address the application
connected to. So `--dst-host <svc>` selects outbound plaintext calls by
their real destination on a meshed pod, before the sidecar encrypts them.
Inbound, the sidecar is expected to deliver plaintext to the app's own
port, which `--port` captures (expected behaviour, not tested here).

That is the design reason in
[`docs/issues/0002-plaintext-socket-probe.md`](../issues/0002-plaintext-socket-probe.md).
The e2e scripts run no mesh, so verify it on your cluster. A redirect that
rewrites the socket's own destination when it connects (a cgroup
`connect4` eBPF hook, which some CNIs' socket load balancing uses) is a
different case: the socket then holds the rewritten address, so
`--dst-host <service>` matches nothing. Use `--dst-ip` with the rewritten
address, or capture inbound (`--port`) on the receiving side instead.

### Segments

ecapture tcp splits each call's bytes into events of at most 16 KiB, one
or more per iovec. A segment that is not the last of its call can
therefore be shorter than 16 KiB. The adapter finds call boundaries by
each event's `Last:`/`Seg:` fields, never by segment size. Anything else
consuming ecapture tcp's output must do the same. `Prev:` chains a
socket's calls per process and direction, so the HTTP/2 alignment and
reorder buffer work as on the TLS source (see
[Data integrity under CPU pressure](#data-integrity-under-cpu-pressure)).

### What it cannot see

These paths never enter `tcp_sendmsg`/`tcp_recvmsg` as user buffers, so
their bytes are not captured:

- Sends by `sendfile`, `splice` or `MSG_SPLICE_PAGES`, for example a Go
  `io.Copy` from a file to a connection.
- Receives by `splice` and other `tcp_read_sock` users,
  `TCP_ZEROCOPY_RECEIVE` and io_uring zero-copy receive.
- Sockets whose protocol operations are replaced: sockmap (`sk_msg`
  programs, as used by some CNIs' socket acceleration; check `bpftool
  prog list` on the node) and kTLS.
- TCP Fast Open data sent with the connect (`MSG_FASTOPEN`): the socket
  has no destination port yet.

`Prev:` does not reveal such a gap, so tcap is not told about it. As with
any missing bytes, the requests involved are dropped and counted only
once the bytes after the gap fail to parse. Reads with `MSG_PEEK`,
`MSG_ERRQUEUE`, `MSG_OOB` or `MSG_TRUNC` are skipped on purpose: peeked
bytes are captured once, by the read that consumes them, and a
`MSG_TRUNC` read discards its bytes without copying them to the caller.

### Evicted in-flight calls

ecapture tcp parks each in-flight call's buffers in a bounded LRU map
(10240 entries per direction) between the hook's entry and its return.
Under extreme concurrency (many threads blocked in a read, or more rarely
in a send on a full buffer), a parked call can be evicted. That call then
never produces an event: the next call's `Prev:` shows no gap, and
ecapture logs no "samples lost" line. On HTTP/2 the evicted bytes show up
as `lost` (the stream ids skipped, or the requests in flight at the
resulting chain break) and sometimes as `outOfOrder`. On HTTP/1.1 they
show up only as `resyncDrops`, and only when the bytes after the hole
fail to parse: a request whose bytes straddled the evicted call is then
dropped at the next resync. When those bytes happen to parse, nothing
counts the hole: a request entirely inside the evicted call is simply
missing, and one whose body straddled it can be emitted with a wrong body
(see [Residual risk, HTTP/1.1](#residual-risk-http11) below).

A second cause has the same symptoms and is host-wide, but **only on
`hooks=kprobe`**: kretprobe exhaustion. The return probe on
`tcp_recvmsg`/`tcp_sendmsg` takes one return slot per call in flight, at
every entry by every process on the node, whatever the filters then
reject, and a thread blocked in a read holds its slot until the read
returns. Past the limit the kernel skips the return probe, so that call
produces no event, no `Prev:` gap and no "samples lost" line, exactly
like an eviction. The pool is the kernel default, max(10, 2 × CPUs).
Measured on a 12-CPU VM with 200 threads blocked in reads on the captured
port: 24 of the 200 reads captured on the kprobe route, 200 of 200 on the
fexit route. On `hooks=fexit` (the default where the kernel supports it)
there is no such pool and only the LRU eviction above applies. On
`hooks=kprobe`, programs that read with blocking sockets on many threads
(anywhere on the node) are a loss risk; Go, nginx and other event-loop
programs read non-blocking and hold a slot only briefly. See
[`docs/issues/0004-tcp-module-follow-ups.md`](../issues/0004-tcp-module-follow-ups.md).

### Kernel

ecapture tcp loads only CO-RE bytecode (the release binary also embeds a
non-CO-RE build of it, which the tcp module refuses), so it needs the
kernel's BTF, and its kprobes' argument handling needs Linux 5.5 or
later. Before applying any self-limit or starting anything, tcap checks
`/sys/kernel/btf/vmlinux` and the kernel release. It refuses (exit `2`,
not overridable by `--allow-unlimited`) with:

```
tcap: ecapture tcp needs Linux >= 5.5 with BTF (/sys/kernel/btf/vmlinux); found <release> (refusing)
tcap: ecapture tcp needs Linux >= 5.5 with BTF (/sys/kernel/btf/vmlinux); found <release> (BTF not readable: <error>) (refusing)
```

At startup tcap logs the direction it derived and, for outbound capture,
the destination set the kernel filter gets (`--dst-host` as `host:port`,
then each `--dst-ip`), for example `tcap: plain source: direction=read
(ecapture tcp --direction recv)` or `tcap: plain source: direction=write
(ecapture tcp --direction send) dst=svc:6060`. That line is printed
before ecapture starts; the hook route follows on its own line once
ecapture has attached (`tcap: plain source: hooks=fexit`, see
[Hook modes](#hook-modes)). Open work on the tcp module (`dst_port` in
the events, untested kernel paths) is in
[`docs/issues/0004-tcp-module-follow-ups.md`](../issues/0004-tcp-module-follow-ups.md).
On amd64, use an image tagged 20261202-v2 or later. The 20261202-v1 tcp
programs are rejected by the verifier on 6.12 kernels. The amd64 plain
source has not yet been run end to end.

There is no flag for `ecapture`'s binary path (it is found next to the
running `tcap` binary), the cgroup/proc filesystem roots or the ecapture
accept timeout (fixed at 60s).

`ecapture` gets `GOMEMLIMIT` set to 60% of `--mem-limit` (in MiB), on both
sources, so its GC works harder well before the shared cgroup limit is
reached. The rest is tcap's own, which runs the adapter and the sinks
in-process.

## Data integrity under CPU pressure

When `--cpu-limit` throttles the capture, ecapture can deliver a
connection's events out of kernel-timestamp order (`--perf-reorder` only
re-sequences within 10ms). For HTTP/2, tcap uses each event's timestamp
(bundled ecapture patch 0003) to drop, and count, any request whose bytes
may have been spliced or misordered, rather than emit it (see the
residual risk below). It refuses to run against an ecapture whose events
lack that timestamp (exit `1`, see
[Exit codes](cli.md#exit-codes)).

The bundled ecapture's patch 0004 also marks the event that ends each
hooked write (`Last:`), numbers each event's chunk within its write
(`Seg:`), and names the connection's previous hooked write (`Prev:`, its
timestamp; the full patch list is in
[AGENTS.md](../../AGENTS.md#where-ecapture-comes-from)). Since crypto/tls
serialises a connection's writes, the `Prev:` links are the client's byte
order on the wire, and tcap parses an HTTP/2 connection only along that
chain:

- A write is parsed only if it directly follows the last one parsed
  (`Prev:`), that one was received whole (every `Seg:`, then `Last:`),
  and its own chunks arrive in order. HTTP/2 frames straddle write
  boundaries freely (grpc-go, for one, flushes its 32KiB write buffer
  mid-frame); a frame left half-assembled is simply continued by the
  next write on the chain.
- A write that arrives before the one it follows (its `Prev:` not seen
  yet, or not received whole yet) is held, and parsed as soon as the
  chain reaches it; writes it unblocks follow in chain order. A held
  write waits at most the hold timeout, within the hold limits (see
  [Hold limits](cli.md#hold-limits)).
- Anything else (a missing chunk, a write following one that was
  dropped, a frame header no client sends, a held write that waited too
  long or a hold limit reached) breaks the chain (`chainBreaks`, and
  `holdBreaks` for the last two): the requests in flight on the
  connection are dropped and counted (`outOfOrder`, or `lost`), and so is
  the write that broke it, if any. Nothing more is parsed until a write
  is exactly a run of well-formed client frame headers from its first
  byte to its last, and the write after it, taken from that first byte,
  also meets only well-formed frame headers (`anchors`; that second write
  may end mid-frame). Held writes are offered to this in write order,
  each first waiting the hold timeout for the write before it, which may
  still arrive. A write that arrives after the chain has moved past it
  (its timestamp is below the last write parsed: it comes before all of
  them on the wire, e.g. a write delivered late) is dropped without
  breaking the chain. Writes dropped are counted in `writeDrops`, and
  requests whose header block was in one of them are counted in `lost`
  when a later request's stream id skips theirs (or, after the last one,
  show up in `uncountableTails`). A connection first seen mid-stream
  starts the same way. The connection's first write (`Prev:0`, the
  HTTP/2 preface) arriving after later writes were parsed is dropped
  without breaking the chain: it comes before all of them on the wire.
- A write reported twice (ecapture's write probe fires again when the
  goroutine's stack grows and the hooked function restarts) is never
  parsed twice. If the original was whole frames the copy is discarded,
  and a request it carried only body data for is dropped and counted in
  `lost`, in case the copy was a genuine identical write; if the original
  ended mid-frame, that ambiguity decides where every later frame
  starts, so it breaks the chain.

tcap refuses to run against an ecapture whose events lack these fields
(exit `1`): without them a write ending exactly on a 16KiB event boundary
cannot be told from a cut one. The bundled ecapture's patch 0005 makes
ecapture read and forward every event still in its perf buffers when it
stops, instead of discarding them.

**Residual risk, HTTP/2 re-alignment:** whether a write starts on a frame
boundary is checked, not known. A write that starts mid-frame is mistaken
for one only if its bytes happen to split into plausible client frame
headers ending exactly at its last byte (about one in 80,000 cut writes
in the adapter's randomized test: two empty DATA frames, which is what
zero-valued protobuf fixed64 fields look like) *and* the write after it,
which then really continues the body the first one was cut from, also
reads as plausible frame headers from the fake boundary on (rare: about
2% per frame header on protobuf-like bytes, far less on random bytes
while the connection's stream ids bound the check). It also needs the
connection to be re-aligning at that moment (after a lost or
long-delayed write, or on a connection first seen mid-stream). A mistaken
write is not harmless in general: if a request body embeds complete
client HTTP/2 frames that exactly fill a hooked write and that write is
mistaken, tcap parses those frames as real: a fake HEADERS frame is
emitted as a request nobody sent, and a fake header block that adds HPACK
table entries corrupts that connection's decoder, so later *real*
requests on the connection can be emitted with another request's `Host`
or header values (every record check passes; nothing is counted). The
check of the write after it does not help when the embedded frames end
exactly where the real frame carrying them ends (the very end of a body
or a DATA frame), with a write boundary exactly where they begin: the
next write then really starts a frame and passes. On a connection first
seen mid-stream, before any stream id is known, the successor check is
weaker (no stream-id bound: about 0.3% per header on random bytes).

**HTTP/1.1 is experimental.** Its reassembly cannot yet re-sequence a
request's writes delivered out of order, so under CPU throttling an
HTTP/1.1 request body may be wrong. The first HTTP/1.1 connection prints,
once:

```
tcap: WARNING: HTTP/1.1 capture is experimental: under CPU throttling request bodies may be wrong
```

Planned fix: use the `Prev:` write sequence (see above) for HTTP/1.1 as
well; today only the HTTP/2 path relies on it.

For HTTP/2, a chunk missing from a write (a failed `bpf_probe_read` skips
its event) or seen before an earlier chunk of its write is detected from
`Seg:` (a chain break). A lost perf sample is reported by ecapture; on an
HTTP/2 connection with `Seg:`/`Prev:` the chain already reveals any event
it lost before anything after it is parsed, and every other connection
has its requests in flight dropped and counted.

### Residual risk, HTTP/1.1

Its reassembly does not use `Seg:`/`Prev:` yet, so a write whose middle
chunk never arrives can't be detected there. If the remaining bytes still
parse and match the request's `content-length`, that request can be
emitted with a silently corrupted body.

## Known limits (detail)

These extend the short list in the
[README](../../README.md#known-limits):

- **Mid-connection attach.** Headers sent before the capture attached are
  unknown. The first requests on each existing connection are either
  `partial`, when the method or path is unknown, or emitted without the
  header fields that couldn't be decoded (counted in `hdrUnknown`). If
  you replay to OpenSearch, set or check `Content-Type` on the replay
  side, or OpenSearch may reject those requests.
- **Streaming gRPC.** A request is emitted when its stream ends
  (`END_STREAM`). A unary or server-streaming call is emitted as soon as
  it is sent; a client-streaming or bidirectional-streaming call is
  emitted only when the client closes its side, as one record holding
  every message it sent (`tcap-decode` writes one line per message). A
  stream still open when the capture stops is counted in `lost`, never
  emitted.
- **Go TLS clients only (TLS source).** ecapture's `gotls` probe hooks
  Go's `crypto/tls`. A TLS client written in another language (OpenSSL,
  BoringSSL, a JVM, ...) is not captured. Expect either ecapture failing
  to attach (tcap exits `1` with ecapture's output) or `emitted=0` with
  the idle warning; which one has not been verified on a real non-Go
  target yet. Support needs an ecapture OpenSSL module, which tcap does
  not drive yet. Cleartext traffic from any language can use the plain
  source.
- **Destination IPs.** They are re-resolved every `--resolve-interval`
  (60s). New IPs are added and old ones are never removed.
- **Very low CPU limits lose most requests, honestly.** At `--cpu-limit
  0.1` ecapture falls behind, held writes time out (`holdBreaks`), and
  each chain break restarts that connection's HPACK decoder, so the
  requests after it become `partial` until the client re-sends its
  headers as literals. In a gRPC benchmark of 200 requests, 11 to 14 were
  emitted at 0.1 CPU against 196 to 200 at the default 0.5; the rest were
  counted (`partial`, `lost`, `outOfOrder`, with a few in
  `uncountableTails`), none emitted corrupt. Watch `holdBreaks` and
  `partial`, and raise `--cpu-limit` if the pod has room.
- **Reorder buffer.** An HTTP/2 write that arrives before the one it
  follows is held within the hold limits (see
  [Hold limits](cli.md#hold-limits)). After a re-alignment, the write
  that re-aligns a connection is only parsed once the write after it has
  arrived too: if that is the last write before the connection goes
  quiet, it waits for the next one, and if none comes it is dropped when
  capture ends (or a hold limit forces it out), counted in
  `uncountableTails` if it carried a request. A connection's first event
  that doesn't look like the start of an HTTP/2 frame or HTTP/1.1 request
  is dropped before any of this (as before), which breaks that
  connection's chain early.
- **Same binary, other pods on the node.** Other pods running the same
  binary on the same node also take the uprobe trap, which is a small CPU
  cost. Their traffic is filtered out in the kernel by cgroup.
