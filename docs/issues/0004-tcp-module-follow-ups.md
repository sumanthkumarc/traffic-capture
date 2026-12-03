# `ecapture tcp` module follow-ups

Status: Open — follow-up (fork work, in the ecapture fork's `internal/probe/tcp` and
`kern/tcp_kern.c`; patch 0006, README "The ecapture fork"). Collected from the final
review of the plain source and the reviews of tasks B2-B4. Related: README "Plain
source"; `0002-plaintext-socket-probe.md` "Follow-ups".

## Kretprobe instances: the limit is host-wide, and maxactive does not reach the kernel

**Implemented (F1/F2, 2026-12-02): auto-selected fexit route with kprobe fallback and
warning.** `ecapture tcp --hook auto|kprobe|fexit` (tcap `--plain-hook`, default `auto`)
attaches fentry/fexit where the kernel supports them and falls back to the kprobe pair
otherwise, logging the reason and a return-slot WARNING; tcap shows the route as `hooks=`
on the stats line and warns once on `kprobe` (README "Hook modes"). Measured on the
12-CPU VM with 200 threads blocked in reads: kprobe 24/200, fexit 200/200
(`test/grpc-e2e.sh blocked-readers`). What follows is the original analysis; on
`hooks=kprobe` it still applies.

**Symptom.** A kretprobe takes one instance per call in flight, at every entry to
`tcp_recvmsg`/`tcp_sendmsg` by every process on the node, whatever the entry program
then rejects. A thread blocked in a read holds its instance for as long as it blocks.
Past the limit the kernel skips the return probe: the call produces no event, `Prev:`
shows no gap (`tcp_last_io` is updated only at return), and nothing logs "samples lost".
HTTP/2 shows the loss as `lost`. HTTP/1.1 shows it only as `resyncDrops`, or not at all.
The module set `DefaultKProbeMaxActive` to 4096 (`kprobeMaxActive`, `tcp_probe.go`; removed
with the fexit route), but gojue/ebpfmanager v0.6.0 never passes it on: `attachKprobe` calls
`link.Kretprobe(name, prog, nil)`, so the kernel default applies, max(10, 2 × possible
CPUs). Measured on a 12-CPU VM: with 200 threads blocked in reads on the captured port,
23 of 200 reads were emitted, with both the old 512 and the new 4096 setting. Go servers
and other event-loop programs read non-blocking and hold an instance only briefly, which
is why the e2e runs never hit it. **Suggested fix**, in order of preference:
1. **Implemented (F1/F2, 2026-12-02): auto-selected fexit route with kprobe fallback and
   warning.** On kernels with BPF trampolines for the arch (x86-64 >= 5.5, arm64 >= 6.0), attach
   `fexit/tcp_recvmsg` and `fexit/tcp_sendmsg`. fexit sees the original argument values
   and the return value in one program, with no instance pool, so the maxactive limit
   disappears. It does NOT remove the ctx maps: by return time the kernel has advanced
   `msg->msg_iter` while copying, so the iovec snapshot must still be taken at entry
   (`fentry`) and carried to `fexit` in a map keyed by pid_tgid, as the kprobe pair does
   today. A blocked thread then holds only its own map entry, not a shared slot. The BTF
   fexit needs is already required. Keep the kprobe pair as the fallback for kernels
   without trampolines. Verified 2026-12-02 on a staging node (Amazon Linux 2023, kernel 6.12,
   amd64): `bpftool feature probe` reports the `tracing` program type available and both
   functions are in `available_filter_functions`; a real fexit attach is still the final proof.
2. Not needed unless the kprobe fallback turns out to be common on the fleet's kernels.
   Make maxactive effective: patch ebpfmanager (or attach these two probes
   directly with cilium/ebpf) to pass `link.KprobeOptions{RetprobeMaxActive: N}`. That
   goes through tracefs `kprobe_events`, so tracefs must be mounted. The kernel caps the
   value; check the cap on the target kernel, since this has not been verified here.
3. Not needed unless the fallback is common, as for option 2. Report skipped returns: poll the kretprobe link's missed count, which
   newer kernels expose through `bpf_link` info (not verified on the target kernel), and
   log it like "samples lost" so tcap drops the requests in flight.

## `dst_port` in the event envelope

**Symptom.** The tcp module's JSON envelope, which tcap's adapter parses, carries no
destination port, although `tcp.Event` has `DstPort` (`internal/probe/tcp/event.go`).
tcap therefore turns its destination-authority guard and dst-port filter off on the
plain source (`authMismatch` is always `0`, README "Plain source"). With them on, the
`--dst-host svc` → port 443 trap (fixed in tcap by requiring `host:port` on the plain
source) would have shown up as `authMismatch` instead of an idle capture. **Suggested
fix.** Populate `dst_port` in the envelope, then enable the guard for outbound plain
capture in tcap.

## `recv_flags_arg5` by parameter count, not name

**Symptom.** Before 5.19 `tcp_recvmsg` had a `nonblock` parameter before `flags`, so
`flags` is the fifth argument there and the fourth after. The module picks the register
from the BTF prototype's parameter count (`kernelRecvmsgParams`, `recvFlagsArg5` in
`tcp_probe.go`), with the kernel version as the fallback. That is right on every
mainline shape, but a distro backport that reorders or adds a parameter would pick the
wrong register, and `MSG_PEEK`/`MSG_TRUNC` reads would no longer be skipped. **Suggested
fix.** Look the `flags` parameter up by name in the BTF prototype and use its index.
Keep the count and the version as the fallback.

## `--local-port` count is not capped at the map size

**Symptom.** `tcp_local_ports` has `max_entries 64` (`kern/tcp_kern.c`), but
`Config.Validate` accepts any number of `--local-port` values, so a 65th would fail
only when the map is populated at start, with a less clear error (not tested). tcap
passes one port today. **Suggested fix.** Reject more than 64 in `Validate`, with a
message that names the limit.

## Kernel paths that were never loaded

**Symptom.** Only the arm64 object on a 7.x kernel has been loaded and exercised (every
e2e run). The pre-6.4 `iov_iter` CO-RE flavours are compile-verified only, and so is the
six-parameter `tcp_recvmsg` (< 5.19).

**amd64 status.** The amd64 `tcp_kern_core.o` was first loaded on a staging node on
2026-12-02 (kernel 6.12 x86_64, image tag 20261202-v1) and the verifier rejected
`tcp_recvmsg_entry`: `dereference of modified ctx ptr R1 off=88 disallowed`. Cause:
`recv_flags_arg5 ? PT_REGS_PARM5(ctx) : PT_REGS_PARM4(ctx)` compiled to a select on the
pt_regs offset and one load through `ctx + offset`. The arm64 object had the same
pattern (offsets 32/24); it passed locally only because the 7.2 verifier accepts a
load through ctx plus a constant, which 6.12 does not. Fixed in `kern/tcp_kern.c`
(both registers loaded directly, the value selected; see the "Verifier rules" note in
its header) from image tag 20261202-v2. The fix was verified locally: the disassembly
now shows two constant-offset ctx loads on both arches, and both objects load on the
7.2 kernel with no modified-ctx state in the verifier log. The amd64 object has
**not yet been run end to end on an amd64 kernel**: that still needs the owner's
re-run on the staging cluster.

**Suggested fix.** Before production use, run the h2c and h2c-out e2e modes on the
target node's kernel and arch (at least one amd64 kernel, and one older than 6.4 if the
fleet has any), and check that the verifier accepts both entry programs. A local load on
the 7.2 VM is not enough: newer verifiers accept patterns older ones reject.
