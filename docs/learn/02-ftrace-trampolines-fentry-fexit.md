# ftrace, BTF, BPF trampolines, fentry and fexit

## What this is

This page explains a second way to hook a kernel function: the BPF trampoline.
It builds on [01-ebpf-and-probes.md](01-ebpf-and-probes.md), which covers kprobes and kretprobes.
Today `ecapture tcp` hooks `tcp_sendmsg` and `tcp_recvmsg` with a kprobe and a kretprobe each.
The kretprobe has a host-wide limit that can lose events silently (`docs/issues/0004-tcp-module-follow-ups.md`).
The preferred fix is to use `fexit` programs, which run on a BPF trampoline.
This page covers ftrace, BTF and CO-RE, the trampoline itself, the open issue and how to check a cluster for support.

## Why it matters for tcap

- The kretprobe pool on a node is small by default. Blocking readers anywhere on the node can use it up, and tcap then misses calls with no warning.
- fexit has no such pool. It removes this loss mode.
- fexit needs kernel features that are not on every node. You must check a cluster before you rely on it.
- tcap already requires BTF for the plain source. BTF is also what fexit needs, so the step is small.

## ftrace

**ftrace** is the kernel's built-in function tracer.
It uses a trick at compile time:

1. The compiler adds a small patchable spot at the start of most kernel functions. At run time this spot is a `nop` (an instruction that does nothing).
2. When nobody traces the function, the `nop` costs almost nothing.
3. When a tracer asks for the function, ftrace rewrites the `nop` into a call.
4. When the tracer stops, ftrace writes the `nop` back.

Not every function has this spot.
Inlined functions and some special functions do not.
The kernel lists every function that ftrace can hook in one file:

```
/sys/kernel/tracing/available_filter_functions
```

This file lives in **tracefs**, a special file system for tracing.
It is usually mounted at `/sys/kernel/tracing`.
If a function is not in this file, you cannot attach fentry or fexit to it.

## BTF

**BTF** (BPF Type Format) is compact type information for the kernel.
It describes every struct, its fields and their offsets, and every function's parameters and return type.
Kernels built with BTF expose it in one file:

```
/sys/kernel/btf/vmlinux
```

We need BTF for two reasons:

- **CO-RE needs it.** Our bytecode is built once and must run on many kernels. BTF tells the loader where each field really is on this kernel. See the next section.
- **Trampolines need it.** The kernel must know a function's exact signature to build a trampoline for it.

tcap checks `/sys/kernel/btf/vmlinux` and the kernel release before it starts the plain source.
Without BTF, or on a kernel older than 5.5, it refuses with exit code `2`.

## CO-RE

**CO-RE** (Compile Once, Run Everywhere) is how one eBPF object file runs on different kernels.
The problem: struct layouts change between kernel versions.
A field can move, change its name or disappear.

CO-RE works in three steps:

1. At compile time, clang records a **relocation** for every field access, for example "field `count` of `struct iov_iter`". It does not hard-code the offset.
2. At load time, the loader (cilium/ebpf, inside ecapture) reads the running kernel's BTF.
3. The loader finds each field in that BTF and writes the real offset into the bytecode.

The code can also ask questions at load time:

- `bpf_core_field_exists(x)` is true if the field exists on this kernel.
- `bpf_core_enum_value_exists(...)` is true if an enum value exists.

The loader resolves these to constants, and the verifier then removes the dead branch.

### Example: `struct iov_iter`

`struct msghdr` holds `msg_iter`, a `struct iov_iter`.
The iterator describes the user buffers that the call copies from or into.
Its layout differs by kernel, and `kern/tcp_kern.c` handles each case:

| Kernel | What changed | How the code handles it |
|---|---|---|
| before 5.14 | The type is `unsigned int type`, with a direction bit mixed in. `ITER_IOVEC` is 4. | A local "flavour" struct `iov_iter___old` with field `type`. The code masks off the direction bit. |
| 5.14 and later | The type is a separate field `iter_type`. | `bpf_core_field_exists(it->iter_type)` picks the new path. |
| 6.0 and later | New kind `ITER_UBUF`: one plain user buffer. `write(2)` and `send(2)` use it. | `bpf_core_enum_value_exists(enum iter_type, ITER_UBUF)`, then read `ubuf`. |
| before 6.4 | The iovec array field is `iov`. | Read through `iov_iter___old`. |
| 6.4 and later | The field is renamed `__iov`. | `bpf_core_field_exists(it->__iov)`. |

A second example is `tcp_recvmsg` itself.
Before Linux 5.19 it had an extra `nonblock` parameter before `flags`.
User space reads the function's parameter count from BTF and tells the program which register holds `flags` (`recv_flags_arg5`).

Only some of these paths have been loaded on a real kernel.
`docs/issues/0004-tcp-module-follow-ups.md` says the pre-6.4 layouts and the amd64 object are compile-verified only.

## The BPF trampoline

A **BPF trampoline** is a small piece of machine code that the kernel generates for one kernel function.
The kernel installs it at that function's ftrace spot.
The kernel calls the trampoline with a direct call, not through the general ftrace machinery.

The trampoline does this on every call:

1. It saves the function's arguments.
2. It calls every attached **fentry** program with those arguments.
3. It calls the real function.
4. It saves the return value.
5. It calls every attached **fexit** program with the arguments and the return value.
6. It returns to the caller.

Key facts:

- The program type is `BPF_PROG_TYPE_TRACING`.
- The attach types are `BPF_TRACE_FENTRY` and `BPF_TRACE_FEXIT`.
- The program gets **typed arguments**, not a register dump. BTF tells the verifier that argument 1 is a `struct sock *`.
- An fexit program sees the arguments and the return value in one place.
- There is **no instance pool**. The trampoline keeps its state on the calling thread's own kernel stack, like a normal function call.
- The overhead is lower than a kprobe pair. There is no breakpoint and no instance to take or give back.

Requirements:

- BTF on the kernel (`/sys/kernel/btf/vmlinux`).
- The function must be in `available_filter_functions`.
- The kernel must support direct calls from ftrace (`CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`).
- Architecture support: x86-64 from Linux 5.5, arm64 from Linux 6.0.

### kprobe + kretprobe compared with fentry + fexit

```mermaid
flowchart TB
    subgraph KP["Today: kprobe + kretprobe"]
        direction TB
        A1[Call tcp_recvmsg] --> A2[Breakpoint or jump at entry]
        A2 --> A3[Entry program reads sk and msg from registers]
        A3 --> A4[Save snapshot in tcp_recv_ctx keyed by pid_tgid]
        A4 --> A5{Free kretprobe instance in pool?}
        A5 -- no --> A6[Return probe skipped, call is missed silently]
        A5 -- yes --> A7[Return address rewritten to kretprobe trampoline]
        A7 --> A8[tcp_recvmsg runs and may block]
        A8 --> A9[Return program reads ret and looks up snapshot]
        A9 --> A10[Emit ret bytes to perf buffer]
    end
    subgraph TR["Proposed: fentry + fexit on a BPF trampoline"]
        direction TB
        B1[Call tcp_recvmsg] --> B2[ftrace spot makes a direct call to the trampoline]
        B2 --> B3[Optional fentry program with typed args]
        B3 --> B4[Trampoline calls tcp_recvmsg, which may block]
        B4 --> B5[fexit program gets typed args and ret together]
        B5 --> B6[Emit ret bytes to perf buffer]
    end
```

## The open issue and how fexit removes it

`docs/issues/0004-tcp-module-follow-ups.md` describes the problem.
In short:

1. Every kretprobe has a pool of instances. The size is `maxactive`.
2. The kernel default is max(10, 2 × possible CPUs).
3. Our module asks for 4096 (`kprobeMaxActive` in `internal/probe/tcp/tcp_probe.go`).
4. gojue/ebpfmanager v0.6.0 stores the value but attaches with `link.Kretprobe(name, prog, nil)`. The kernel never receives 4096, so the default applies.
5. On a 12-CPU VM with 200 threads blocked in `read(2)` on the captured port, 23 of 200 reads produced events. With 16 threads, 16 of 16 did.
6. No "samples lost" line appeared. The loss was silent.

The issue lists three fixes, in order of preference:

1. **Use fexit on `tcp_sendmsg` and `tcp_recvmsg`** where the kernel has BPF trampolines for the architecture. Keep the kprobe pair as the fallback for older kernels.
2. **Make `maxactive` effective.** Patch ebpfmanager, or attach the two kretprobes directly with cilium/ebpf and `link.KprobeOptions{RetprobeMaxActive: N}`. This path goes through tracefs `kprobe_events`, so tracefs must be mounted. The kernel caps the value, and the cap has not been checked on our kernels.
3. **Report missed returns.** Read the kretprobe link's missed count and log it like "samples lost". This was not verified on the target kernel.

fexit removes the problem at its root:

- A blocked thread holds no shared resource. It only holds its own stack frame.
- The return value and the original argument values arrive in one fexit program. One caution: by return time the kernel has already advanced the `msg_iter` inside `msghdr` while it copied the bytes. The buffer positions seen at fexit are no longer the start of the copied data. So an fentry program must still snapshot the buffers, and a context map still carries that snapshot to fexit. fexit removes the instance pool, not the context map. (This corrects an earlier note in issue 0004.)
- The BTF that fexit needs is already a requirement of the plain source.

The fexit route is now implemented (2026-12-02). `ecapture tcp --hook auto` (tcap's
`--plain-hook`, default `auto`) attaches fentry and fexit programs on both functions where
the kernel supports them, and falls back to the kprobe pair otherwise, with a logged
reason and a warning. The `kprobeMaxActive` setting is gone. To see which route is
active, read `hooks=` on tcap's stats line (`hooks=fexit` or `hooks=kprobe`), or the
`tcap: plain source: hooks=...` line after the startup line. On the 12-CPU VM, 200
threads blocked in `read(2)` gave 24 of 200 events on the kprobe route and 200 of 200 on
the fexit route (`test/grpc-e2e.sh blocked-readers`).

## What we verified on our staging cluster

These checks ran on 2026-12-02:

- Every node runs Amazon Linux 2023 with kernel 6.12, on both amd64 and arm64.
- 6.12 is above both trampoline floors (x86-64 5.5, arm64 6.0).
- The staging node we checked is amd64 with 16 CPUs. So today's default kretprobe pool there is max(10, 2 × 16) = 32.
- `/sys/kernel/btf/vmlinux` is present (about 4.9 MB).
- `bpftool feature probe` reports these program types as available: `kprobe`, `tracepoint`, `tracing` and `lsm`. `tracing` is the type for fentry and fexit.
- `tcp_sendmsg` and `tcp_recvmsg` are both in `available_filter_functions` (50,395 entries in total).

So fix option 1 is possible on that cluster.

## How to re-check another cluster

Run these steps on each node type (each kernel and architecture) in the cluster.

1. Open a root shell on the node, for example with `kubectl debug node/<node-name> -it --image=<image-with-bpftool>`.
2. Enter the host file system: `chroot /host`.
3. Print the kernel release: `uname -r`.
4. Print the architecture: `uname -m`. Compare the release with the floor for that architecture (x86_64: 5.5, aarch64: 6.0).
5. Print the possible CPUs: `cat /sys/devices/system/cpu/possible`. The default kretprobe pool is max(10, 2 × that count).
6. Check BTF: `ls -lh /sys/kernel/btf/vmlinux`. The file must exist and be readable.
7. Probe program types: `bpftool feature probe kernel | grep -E 'program_type (kprobe|tracing) '`. Look for `eBPF program_type tracing is available`.
8. Check that tracefs is mounted: `ls /sys/kernel/tracing/available_filter_functions`.
9. If the file is missing, mount tracefs: `mount -t tracefs nodev /sys/kernel/tracing`.
10. Check both functions: `grep -E '^tcp_(sendmsg|recvmsg)$' /sys/kernel/tracing/available_filter_functions`. You must see two lines.
11. Optionally, check the kernel config: `grep DYNAMIC_FTRACE_WITH_DIRECT_CALLS /boot/config-$(uname -r)`. This file is not on every distribution, and we did not run this step on the staging node.
12. Write down the results for each node type.

Steps 7 and 10 show that the kernel can load a tracing program and that the functions can be hooked.
They do not attach a real fexit program.
The final proof is a real attach on that kernel.

## Pitfalls

- **`tracing is available` is not an attach test.** bpftool loads a minimal program. A real fexit attach can still fail, for example without direct-call ftrace support.
- **Inlined functions cannot be hooked.** Always check `available_filter_functions` on the target kernel. A function can disappear in a future kernel.
- **arm64 needs 6.0.** An older arm64 node can pass the x86 floor of 5.5 and still have no trampolines.
- **Keep the kprobe fallback.** The plain source supports Linux 5.5 and later. fexit alone would drop arm64 nodes older than 6.0.
- **Arguments are pointers, not copies.** fexit gets the original `msg` pointer, but the kernel advances `msg->msg_iter` while it copies data. At exit the iterator no longer points at the start of the copied bytes. A fexit design must account for this, or keep an fentry snapshot. This is our inference from how the iterator works; check it in the design.
- **tracefs mount point.** Some systems mount tracefs under `/sys/kernel/debug/tracing` instead. Check both paths.
- **Do not trust one node.** A cluster can mix kernels and architectures. Check each node group.

## Further reading

- [ftrace, Function Tracer (kernel docs)](https://docs.kernel.org/trace/ftrace.html)
- [BPF Type Format, BTF (kernel docs)](https://docs.kernel.org/bpf/btf.html)
- [BPF_PROG_TYPE_TRACING, fentry and fexit (docs.ebpf.io)](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_TRACING/)
- [Kernel Probes, kretprobe and maxactive (kernel docs)](https://docs.kernel.org/trace/kprobes.html)
- [BPF CO-RE reference guide (Andrii Nakryiko)](https://nakryiko.com/posts/bpf-core-reference-guide/)
- [BPF portability and CO-RE (Andrii Nakryiko)](https://nakryiko.com/posts/bpf-portability-and-co-re/)
- [The iov_iter interface (LWN)](https://lwn.net/Articles/625077/)
- [gojue/ebpfmanager](https://github.com/gojue/ebpfmanager)
