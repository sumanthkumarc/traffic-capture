# eBPF, maps and probes

## What this is

This page explains the kernel technology under `tcap --source plain`.
eBPF lets us run small, safe programs inside the Linux kernel.
Our `ecapture tcp` module attaches such programs to two kernel functions: `tcp_sendmsg` and `tcp_recvmsg`.
The programs copy the bytes that an application sends or receives and pass them to user space.
This page covers the verifier, the JIT, maps, probe types and the perf buffer.
Each section links the concept to the real code in the ecapture fork (`kern/tcp_kern.c`, `internal/probe/tcp/`).

## Why it matters for tcap

- tcap does not change the application. It watches the kernel instead.
- The kernel only accepts our programs if they pass the verifier. Code changes in `kern/tcp_kern.c` can fail to load for this reason.
- Some loss modes come from eBPF itself: a full perf buffer, an evicted LRU entry, a missed kretprobe. You need to know them to read tcap's stats.
- The probe type decides the kernel floor. The plain source needs Linux 5.5 or later with BTF, and tcap refuses to start otherwise (exit code `2`).

## eBPF in one minute

- **eBPF** (extended Berkeley Packet Filter) is a small virtual machine inside the Linux kernel.
- An **eBPF program** is bytecode for that machine. We write it in C and compile it with clang.
- A user-space **loader** sends the bytecode to the kernel with the `bpf(2)` system call. In our case the loader is ecapture.
- The kernel checks the program, translates it to machine code and attaches it to a **hook**.
- A **hook** is a point in the kernel where the program runs, for example the start of a function.
- The program runs every time the kernel reaches that hook, on the CPU that reached it.
- The program cannot call arbitrary kernel functions. It can only call **helpers**, a fixed set of kernel functions for eBPF, for example `bpf_probe_read_user` or `bpf_perf_event_output`.

## The verifier

The **verifier** is the part of the kernel that checks a program before it loads.
It walks every possible path through the program and simulates each instruction.
It proves these things:

- The program always ends. Loops must have a bound that the verifier can see.
- Every memory access is in bounds. For example, a copy into a 16 KiB buffer must have a length that is provably 16 KiB or less.
- The program reads no uninitialised stack or register.
- The program calls only the helpers its program type allows.
- The program uses at most 512 bytes of stack.

The verifier also has a work limit.
It stops after it has processed 1,000,000 instructions for one program, counted over all the paths it explores.
A short program can still hit this limit if it has many branches, because each branch multiplies the paths.

### How our tcp code met the limit

Our kernel code hit the 1,000,000 limit once.
The emit loop caused it.
The verifier tracked the segment length back through many earlier values, so it kept every segment's paths apart.
We fixed it with three techniques, all in `kern/tcp_kern.c`:

1. **Hand-unrolled segment calls.** `tcp_emit` calls `tcp_emit_seg` 16 times with a constant segment number. There is no loop for the verifier to analyse.
2. **Volatile re-read.** `tcp_emit_seg` stores the segment length into the event and reads it back through a `volatile` load. The verifier then treats the length as a fresh value with a simple bound. This stops the path explosion.
3. **Constant indices.** The code writes `iov_base[0]` to `iov_base[3]` through `if` branches, not through a variable index. The verifier can check constant indices easily.

The 16 KiB event does not fit in the 512-byte stack.
So the program builds each event in a per-CPU scratch map (`tcp_evt_scratch`) instead.

## The JIT

The **JIT** (just-in-time compiler) translates eBPF bytecode into native machine code for the CPU, for example x86-64 or arm64.
The kernel does this once, at load time, after the verifier accepts the program.
The program then runs at close to the speed of normal kernel code.
On most distribution kernels the JIT is on by default.
You can check it with `cat /proc/sys/net/core/bpf_jit_enable` (1 means on).

## Maps

A **map** is a data store that eBPF programs and user space share.
The kernel owns the memory.
Each map has a type, a key size, a value size and a fixed maximum number of entries.
Maps are the only way for a program to keep state between runs.

These are the map types our tcp module uses:

- **HASH.** A normal hash table. When it is full, an insert fails.
- **LRU_HASH.** A hash table that removes the least recently used entry when it is full. The insert always succeeds. The cost is that an old entry can disappear without any error. For us that is a **silent drop**: the data in that entry is gone and nothing logs it.
- **PERCPU_ARRAY.** An array with one copy of each value per CPU. A program updates its own CPU's copy, so it needs no lock. User space sums the copies.
- **PERF_EVENT_ARRAY.** The handle to the perf buffer. See "The perf buffer" below.

### The maps in `kern/tcp_kern.c`

| Map | Type | Max entries | What it is for |
|---|---|---|---|
| `events` | PERF_EVENT_ARRAY | 1024 | Carries the events to ecapture in user space. |
| `tcp_dst_filter` | HASH | 256 | The `--dst` / `--dst-host` filter. Key: remote IP and port. A socket is captured only if its remote address is a key. |
| `tcp_local_ports` | HASH (u16 to u8) | 64 | The `--local-port` filter. Key: the socket's local port in host byte order. |
| `tcp_last_io` | LRU_HASH | 10240 | Key `{sk, pid, dir}`. Value: the timestamp of the last call. It fills the event's `Prev` field. |
| `tcp_drops` | PERCPU_ARRAY | 1 | Counts events that `bpf_perf_event_output` could not write. |
| `tcp_send_ctx` | LRU_HASH | 10240 | Key `pid_tgid`. Holds the entry snapshot of a `tcp_sendmsg` call until it returns. |
| `tcp_recv_ctx` | LRU_HASH | 10240 | Key `pid_tgid`. Holds the entry snapshot of a `tcp_recvmsg` call until it returns. |
| `tcp_evt_scratch` | PERCPU_ARRAY | 1 | The event under construction, one per CPU. |

The entry snapshot is `struct tcp_call_ctx`: the socket pointer `sk`, up to four user buffers (`iov_base[4]`, `iov_len[4]`), the buffer count `nr` and the flag `is_ubuf`.

User space also fills some settings before load as read-only constants (for example `dst_filter_enabled`, `capture_send`, the target cgroup).
These are global variables in the `.rodata` section, not maps you can change later.

## Hook types

### kprobe

A **kprobe** (kernel probe) runs a program when the kernel reaches a chosen instruction.
We put it at the first instruction of a function.
The kernel replaces that instruction with a breakpoint or a jump to the kprobe handler.
The handler runs our eBPF program with a copy of the CPU registers (`struct pt_regs`).
The function's arguments are in those registers.
So at entry we can read `sk` and `msg` with `PT_REGS_PARM1(ctx)` and `PT_REGS_PARM2(ctx)`.
The program type is `BPF_PROG_TYPE_KPROBE`.

### kretprobe

A **kretprobe** (kernel return probe) runs a program when a function returns.
It works like this:

1. The kernel puts a normal kprobe at the function's entry.
2. At entry, the kernel takes one free **instance** from a pool. An instance is a small record.
3. The kernel saves the real return address in the instance.
4. The kernel replaces the return address with the address of a kernel trampoline.
5. The function runs as usual.
6. The function returns to the trampoline, not to its caller.
7. The trampoline runs our eBPF program. The program reads the return value with `PT_REGS_RC(ctx)`.
8. The trampoline returns the instance to the pool and jumps to the saved return address.

The pool has a fixed size called **maxactive**.
The default is max(10, 2 × CPUs), where the kernel counts possible CPUs.
The pool belongs to the probe, not to a process, so it is host-wide.
Every call of `tcp_recvmsg` by every process on the node takes an instance, even when our program then rejects the call.
A thread that blocks inside `tcp_recvmsg` holds its instance until the read returns.
When the pool is empty, the kernel skips the return probe and counts a **missed** return.
A missed return means no event, no `Prev` gap and no "samples lost" line.

Our module asks for 4096 instances (`kprobeMaxActive` in `internal/probe/tcp/tcp_probe.go`).
That setting does not reach the kernel today.
gojue/ebpfmanager v0.6.0 stores it but attaches with `link.Kretprobe(fn, prog, nil)`, so the kernel default applies.
On a 12-CPU VM with 200 threads blocked in `read(2)`, only 23 of 200 reads produced events.
With 16 threads, 16 of 16 did.
Go servers read with non-blocking sockets, so each thread holds an instance only briefly.
See `docs/issues/0004-tcp-module-follow-ups.md` and the next page for the fix.

### uprobe and uretprobe

A **uprobe** (user probe) is a kprobe for a user-space program.
It patches an instruction inside an executable file, for example a Go binary.
Every process that runs that file then triggers the program.
A **uretprobe** is the return version. It also rewrites the return address, like a kretprobe.

The `tls` source uses uprobes (ecapture's gotls module, `internal/probe/gotls/`, `kern/gotls_kern.c`):

- **Write side.** A uprobe on `crypto/tls.(*Conn).writeRecordLocked` reads the plaintext before Go encrypts it.
- **Read side.** ecapture does not use a real uretprobe on `crypto/tls.(*Conn).Read`. It decodes the function's machine code, finds every `RET` instruction and attaches a plain uprobe at each one. At a `RET` the read is complete, so the plaintext is in the buffer.
- **Go ABI.** Go 1.17 and later pass arguments in registers. Older Go passes them on the stack. The module has a `_register` and a `_stack` version of each program and picks one from the binary.

The usual reason given for the `RET` approach is that a uretprobe's rewritten return address does not mix well with Go's runtime, which can move goroutine stacks.
The fork's code does not state this reason; treat it as background.

## Why we need both an entry hook and a return hook

Each hook sees only part of the story:

- **At entry** the arguments are available: the socket `sk`, the message `msg` and the flags. But no bytes have moved yet. For a receive, the user buffers are still empty.
- **At return** the return value `ret` is available: the number of bytes that the call really moved. But the argument registers now hold other values.

So the module splits the work:

1. The entry program (kprobe) reads `sk` and `msg`, applies the filters and saves a snapshot of the user buffers.
2. It stores the snapshot in `tcp_send_ctx` or `tcp_recv_ctx`, keyed by `pid_tgid`.
3. The return program (kretprobe) looks up the snapshot by the same `pid_tgid`, reads `ret` and copies exactly `ret` bytes.

`pid_tgid` is a 64-bit value from `bpf_get_current_pid_tgid()`: the process id in the high 32 bits and the thread id in the low 32 bits.
One thread runs only one `tcp_sendmsg` call at a time, so the key is unique while the call is in flight.

We emit `ret` bytes, never the requested size.
A non-blocking socket can accept fewer bytes than asked (a **short write**).
Go then retries the rest as a new system call, which our probe sees as a new call.
The h2c-sndbuf e2e test proves this: about 200 of about 600 writes were short, and the decoded bytes equalled the sent bytes.

If a return probe is missed, the snapshot stays in the map.
So every reject path in the entry program deletes the thread's old snapshot.
It does a lookup first, because a lookup takes no lock and nearly every call on the node is rejected.

## The perf buffer

The **perf buffer** is a set of ring buffers, one per CPU, that the kernel shares with user space.
The `events` map (PERF_EVENT_ARRAY) is the handle to them.
The program writes an event with `bpf_perf_event_output(..., BPF_F_CURRENT_CPU, ...)`, so each CPU writes to its own ring.
ecapture reads all rings with cilium/ebpf's `perf.NewReader`.
ecapture's default ring size is 8 MiB per CPU (`DefaultMapSizePerCpu`).

A ring can fill up when user space reads slower than the kernel writes.
There are two signals for this:

- The kernel side: `bpf_perf_event_output` fails, and the program increments `tcp_drops`. A poller in `tcp_probe.go` turns increases into a log line.
- The reader side: the reader reports `LostSamples`, and ecapture's base probe logs it.

Both produce the same text: `Perf buffer full, samples lost`.
tcap matches on "samples lost" and taints all connections, so it never emits a record that could be corrupt.

## The whole send or receive path

```mermaid
sequenceDiagram
    participant App as Application
    participant K as Kernel tcp_sendmsg or tcp_recvmsg
    participant E as kprobe entry program
    participant Ctx as ctx map keyed by pid_tgid
    participant R as kretprobe return program
    participant PB as Perf buffer per CPU
    participant EC as ecapture user space
    participant T as tcap

    App->>K: write, writev, read or recvmsg syscall
    K->>E: function entry hits the kprobe
    E->>E: filter by cgroup, then dst ip:port or local port
    E->>Ctx: save snapshot of sk and up to 4 iovecs
    K->>K: function body copies bytes and returns ret
    K->>R: function return hits the kretprobe
    R->>Ctx: look up snapshot, then delete it
    R->>R: read ret, skip if ret is 0 or less
    R->>PB: emit ret bytes as segments of at most 16 KiB
    PB->>EC: perf reader reads each CPU ring
    EC->>T: one event per segment, Last 1 on the final one
    T->>T: order per connection, parse HTTP, write records
```

Each event has the gotls `go_tls_event` layout: pid, tid, comm, fd (low 32 bits of `sk`), the 4-tuple, the type (0 = WRITE for sends, 1 = READ for receives), `Last`, `Seg`, `Prev`, the timestamp, the length and the data.

## Pitfalls

- **LRU eviction is silent.** Under heavy concurrency an in-flight snapshot in `tcp_send_ctx` or `tcp_recv_ctx` can be evicted. That call produces no event and no "samples lost" line.
- **kretprobe misses are silent too.** The pool is host-wide and small by default. Blocking readers anywhere on the node can use it up.
- **The perf buffer can fill.** A slow consumer causes "samples lost". tcap then taints the connections, so you lose requests, not correctness.
- **Some receive flags are skipped on purpose.** Reads with `MSG_PEEK`, `MSG_ERRQUEUE`, `MSG_OOB` or `MSG_TRUNC` emit nothing.
- **Some paths never reach the hook.** `sendfile`, `splice`, sockmap, kTLS, TCP Fast Open data and zero-copy receive are invisible.
- **Verifier changes are fragile.** A small edit in the emit code can push the verifier past 1,000,000 instructions. Load-test every kernel change on a real kernel.
- **Only four iovecs per call.** The snapshot keeps up to four buffers, and one call emits at most 16 segments. A longer call is cut, and no segment carries `Last:1`.

## Further reading

- [What is eBPF? (ebpf.io)](https://ebpf.io/what-is-ebpf/)
- [eBPF verifier (kernel docs)](https://docs.kernel.org/bpf/verifier.html)
- [Kernel Probes, including kretprobe and maxactive (kernel docs)](https://docs.kernel.org/trace/kprobes.html)
- [Uprobe-tracer (kernel docs)](https://docs.kernel.org/trace/uprobetracer.html)
- [BPF_PROG_TYPE_KPROBE (docs.ebpf.io)](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_KPROBE/)
- [BPF_MAP_TYPE_LRU_HASH (docs.ebpf.io)](https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_LRU_HASH/)
- [BPF_MAP_TYPE_PERF_EVENT_ARRAY (docs.ebpf.io)](https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_PERF_EVENT_ARRAY/)
- [cilium/ebpf, the Go library ecapture uses](https://github.com/cilium/ebpf)
