# Plain source: capture plaintext at the socket with eBPF instead of pcap

Status: Done — resolved by `ecapture tcp` (B2–B8): the `ecapture tcp` module, B2-B4;
tcap's plain source on it, B5; parity with the gor-based path on every e2e mode, B6-B7.
The gor-based plain path was then removed (B8), and the gor binary and libpcap left the
image (B9; see "Consequence" below, now done). The plain source as it now works is
documented in the README, ["Plain source"](../../README.md#plain-source). What follows
is the original proposal, kept as history; "Follow-ups" below is still open. Related:
`0001-single-gor-middleware-mode.md` (moot now that gor A is gone).

## Problem

The plain source (`--source plain`) captures with gor's packet capture, which taps the
network device. Two limits follow from where that tap sits.

**No destination filter for outbound traffic on a service-mesh pod.** A sidecar mesh
redirects the application's outbound connections to the sidecar proxy with a NAT rule in
the netfilter `OUTPUT` chain. NAT rewrites the destination in the packet headers before
the packet reaches any device, so pcap on `lo` sees every outbound connection as
`<pod ip> -> 127.0.0.1:<proxy port>` and the real destination is gone. The original
destination survives only in the connection-tracking entry (what the proxy reads with
`SO_ORIGINAL_DST`), which pcap cannot see. On `eth0` the destination is visible again but
the bytes are encrypted by the proxy. So on a meshed pod the plain source can only capture
inbound traffic on the application's own port (`--port`), and outbound plaintext calls
cannot be selected by destination at all.

**No loss signal.** gor's binary-mode reassembly groups packets by connection and ACK
number and emits a message when the group goes quiet; a dropped packet produces a shorter
message with no mark (see the README, "Loss on the plain source"). The adapter then has no
Seg/Prev boundaries to detect the hole, which is why the plain path cannot make the
"never emit a possibly-corrupt record" promise the TLS path makes.

## Proposal

Add a plaintext socket probe to the ecapture fork, as a sibling of the gotls module, and
let `tcap --source plain` use it instead of gor A.

- Hook the kernel's TCP send path (for example a kprobe on `tcp_sendmsg`, or an
  `sk_msg`/`sockops` program) for sockets owned by the target cgroup. The socket still
  holds the application's real destination even when the packets are NAT-redirected, so
  the existing in-kernel `--dst`/`--dst-host` filter applies unchanged.
- Emit each write as an event in the same format the gotls module emits today: the
  payload, the destination, the connection identity, and the Last/Seg/Prev write-boundary
  fields. The adapter, the alignment state machine, the reorder buffer and the stats are
  then shared with the TLS path with no changes.
- `--source plain` keeps `--port` for inbound capture (server side: hook the receive path,
  `tcp_recvmsg` or equivalent, for the application's listening sockets) and gains
  `--dst-host` for outbound capture, both filtered in the kernel.
- gor A, the relay listener, its peer check, the plain reader's hold-and-sort buffer and
  the GOMEMLIMIT split are removed; gor B remains as the single output layer.

## Consequence: gor becomes optional in the image

Once both sources deliver events from eBPF probes, gor's only remaining role in the
capture image is the output layer behind tcap (`--input-tcp` -> `--output-kafka` /
`--output-file`). That role is small enough to absorb: tcap would write gor's record
format itself (the `type id timestamp latency` header, payload, separator, so replay with
upstream gor and the existing dump tooling keep working) to a Kafka client library and to
rotated files, with a bounded flush on shutdown. That removes gor B, the loopback
listener, the auth-token file and the peer check from the TLS path as well, leaves the
image with ecapture and tcap only, and makes the goreplay fork's shutdown fixes a pure
upstream contribution rather than a pinned dependency. Costs: a Kafka client dependency
in tcap, re-implementing file chunking/append and the Kafka producer settings operators
rely on today, and re-validating the record format against replay. Replay itself stays
on upstream gor, unchanged. Decide this after the probe exists; it is independent of it.

## Costs and open questions

- A new eBPF module in the ecapture fork: kernel-version coverage (CO-RE helps, but the
  TCP send path differs across kernels), and `--source plain` would then need the same
  privileges the TLS source needs today (eBPF, the target cgroup check).
- Every TCP send in the target cgroup takes the probe, including non-HTTP traffic
  (databases, caches); the filter must drop those in the kernel, by destination or port,
  before copying the payload.
- The receive-side hook for inbound capture sees data as the application reads it, not as
  it arrived; ordering and boundaries need the same care as the write side.
- Interaction with the mesh's own TLS: for an outbound call that the application sends in
  plaintext and the sidecar wraps in mTLS, the socket hook sees the plaintext, which is
  the desired behaviour; document it, since it is more than pcap on `eth0` would show.

## Alternatives considered

- **A netfilter copy before NAT.** A `mangle OUTPUT` rule with `NFLOG` (or `NFQUEUE`)
  copies the packet with its original destination to userspace, and libpcap can read
  `nflog:<group>` as a pseudo-interface. It works for a one-off investigation but
  modifies the pod's netfilter rules next to the mesh's own, needs `NET_ADMIN`, must be
  cleaned up, and gor's interface discovery does not know `nflog:` devices. It also
  keeps pcap's reassembly and therefore the loss-signal gap.
- **Mesh interception in TPROXY mode**, which preserves the original destination in the
  packet. A per-pod mesh setting, not a capture-tool setting.
- **The sidecar proxy's own tap/access-log facilities**, which see the plaintext they
  proxy. Mesh-native and destination-aware, but outside this tool and dependent on the
  mesh configuration of every pod captured.

## Acceptance

- An outbound plaintext h2c call from a meshed pod is captured by destination with
  `--source plain --dst-host <svc>`; records match the server-side capture of the same
  window (same path/body pairs, equal or higher count).
- Inbound capture on `--port` matches today's gor-based plain source on the existing h2c
  e2e (200/200, SIGTERM session lossless).
- The accounting identity holds with `uncountableTails == 0` on the plain path, and the
  README's "Loss on the plain source" section can be reduced to the TLS path's residuals.
- CPU at the 0.5-core limit compared against the gor-based plain path at the same rate.

## Follow-ups

The tcp module's own follow-ups (fexit instead of the kretprobes, the kretprobe instance
limit, `dst_port`, the `recv_flags_arg5` lookup, the local-port cap, unloaded kernel
paths) are in [`0004-tcp-module-follow-ups.md`](0004-tcp-module-follow-ups.md); the
decoder-side ones in [`0003-before-the-first-real-decoder.md`](0003-before-the-first-real-decoder.md).

- Populate `dst_port` in the tcp module's envelope so tcap's authority guard can run.
- Registered decoders see no reads in the adapter's `both` direction. A decoder sees only
  the reads of connections it owns, and the module's connection id carries a direction
  token (`tcp:<pid>_<send|recv>_<local>-<remote>`), so one socket's sends and receives
  arrive as two connections and the reads land on one no decoder owns. Either merge the
  send and recv ids of the same socket (key on pid, local and remote, ignoring the token),
  or let a decoder own both connections of a socket. The CLI does not select `both` today
  (`--port` with `--dst-*` is `requests`), so nothing is lost yet.
