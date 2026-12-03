# Kernel hook points: tcp_sendmsg and tcp_recvmsg

## What this is

This page explains where the plain source attaches inside the kernel, and why there.
An application sends and receives TCP bytes with system calls.
Many different system calls reach the same two kernel functions: `tcp_sendmsg` and `tcp_recvmsg`.
`ecapture tcp` hooks those two functions with a kprobe and a kretprobe each.
The page also covers what the kernel tells us at those points: the socket, the application's buffers and the return value.
It ends with the paths the hooks cannot see, and with how the TLS source hooks a different place.

## Why it matters for tcap

- One hook point covers every way a program can send on a TCP socket with its own buffer. Go, Java, Python and nginx all end up there.
- The hook reads the socket, not the packet. A service-mesh NAT rule changes packets, so the socket still holds the real destination.
- The return value decides how many bytes are real. If you read the wrong count, you get duplicated or missing bytes.
- Some kernel paths skip these functions. Bytes on those paths are invisible, and tcap is not told about it.
- You need this model to read the "What it cannot see" list in the README ("Plain source").

## System calls in one minute

- A **process** runs in **user space**. It cannot touch the network card or kernel memory directly.
- A **system call** (syscall) is a request from a process to the kernel, for example "send these bytes on socket 7".
- The process puts the syscall number and its arguments in CPU registers and runs a special instruction. The CPU then switches to **kernel mode**.
- The kernel does the work and returns one number, the **return value**. A negative value is an error code, for example `-EAGAIN`.
- A **file descriptor** (fd) is a small integer that names an open file or socket inside one process.
- A **socket** is the kernel object behind a network fd. For TCP the kernel keeps its state in a `struct sock`.
- C programs call syscalls through **libc** (for example glibc). Go does not use libc for this: the Go runtime makes the syscalls itself.

## The write family and the read family

The kernel offers several syscalls to send bytes on a socket.
They differ in how the caller passes buffers and options.

| Syscall | Buffers | Extra options |
|---|---|---|
| `write(2)` | one buffer | none |
| `writev(2)` | an array of buffers | none |
| `send(2)` | one buffer | flags |
| `sendto(2)` | one buffer | flags, destination address |
| `sendmsg(2)` | an array of buffers in a `struct msghdr` | flags, address, control data |

The read side mirrors it: `read(2)`, `readv(2)`, `recv(2)`, `recvfrom(2)` and `recvmsg(2)`.

For TCP, Go's `net` package uses `write`/`writev` to send and `read` to receive.
It does not use `send` or `recv` there.
This matters when you trace a Go program (see "How to see this yourself").

## How the calls converge

The kernel is built in layers.
Each layer knows less about the caller and more about the protocol.

1. **Syscall entry.** Each syscall has its own entry function. `write` and `read` are generic file syscalls. `sendto`, `sendmsg`, `recvfrom` and `recvmsg` are socket syscalls.
2. **VFS file operations.** VFS (Virtual File System) is the layer that makes every fd look like a file. A socket fd has its own file operations. `write`/`writev` reach `sock_write_iter`, and `read`/`readv` reach `sock_read_iter`.
3. **Socket layer.** The socket syscalls go here directly (for example `__sys_sendmsg`). All paths now meet in `sock_sendmsg` or `sock_recvmsg`.
4. **Protocol family operations.** The socket layer calls the address family's operation, for example `inet_sendmsg` and `inet_recvmsg`.
5. **Protocol operation.** The family calls the protocol's function. For TCP this is `tcp_sendmsg` or `tcp_recvmsg`, for both IPv4 and IPv6.

So five send syscalls become one function, and five receive syscalls become one function.
That is why the plain source needs only four programs: entry and return of each.

### Send path

```mermaid
flowchart TD
    A["App code, e.g. Go conn.Write"] --> B["Go runtime or libc: write / writev / send / sendto / sendmsg"]
    B --> C["Kernel syscall entry"]
    C --> D["VFS file ops: sock_write_iter (write, writev)"]
    C --> E["Socket syscalls: __sys_sendto, __sys_sendmsg"]
    D --> F["Socket layer: sock_sendmsg"]
    E --> F
    F --> G["Family op, e.g. inet_sendmsg"]
    G --> H["tcp_sendmsg(sk, msg, size)"]
    P1(["kprobe tcp_sendmsg_entry: filter, snapshot buffers"]) -. at entry .-> H
    H -. at return .-> P2(["kretprobe tcp_sendmsg_ret: emit ret bytes"])
    H --> I["TCP/IP: send queue, segments, IP, netfilter NAT"]
    I --> J["NIC driver and network card"]
```

Note where NAT sits: below our hook.
The mesh redirect rewrites packets after `tcp_sendmsg` has already queued the bytes.

### Receive path

```mermaid
flowchart BT
    J["Network card and NIC driver"] --> I["TCP/IP: packets reassembled into the socket receive queue"]
    I --> H["tcp_recvmsg(sk, msg, len, flags, addr_len)"]
    P1(["kprobe tcp_recvmsg_entry: skip flags, filter, snapshot empty buffers"]) -. at entry .-> H
    H -. at return .-> P2(["kretprobe tcp_recvmsg_ret: read ret bytes now in the buffers"])
    H --> G["Family op, e.g. inet_recvmsg"]
    G --> F["Socket layer: sock_recvmsg"]
    F --> D["VFS file ops: sock_read_iter (read, readv)"]
    F --> E["Socket syscalls: __sys_recvfrom, __sys_recvmsg"]
    D --> B["Go runtime or libc: read / readv / recv / recvfrom / recvmsg"]
    E --> B
    B --> A["App code, e.g. Go conn.Read"]
```

Packets arrive earlier and wait in the receive queue.
`tcp_recvmsg` copies bytes out of that queue when the application asks for them.
So the receive hook sees what the application consumed, in order, not individual packets.

## The probes we attach

- A **kprobe** runs our program when a kernel function starts. It can read the function's arguments from the registers.
- A **kretprobe** runs our program when the same function returns. It can read the return value. The argument registers hold other values by then.
- Because of that, the entry program saves what the return program needs in a map. The key is the thread id (`pid_tgid`). A thread is inside at most one syscall at a time, so the key is unique while the call runs.

The exact signatures, as the code comments in `kern/tcp_kern.c` give them:

```c
int tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size);

/* Linux 5.19 and later */
int tcp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len, int flags, int *addr_len);

/* before 5.19 */
int tcp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len, int nonblock, int flags, int *addr_len);
```

- `sk` is the socket. Our code reads the 4-tuple from it (local and remote address and port).
- `msg` describes the application's buffers.
- `size` / `len` is how many bytes the caller asked for.
- `flags` is the receive flags. Older kernels had an extra `int nonblock` argument before it, so `flags` moved from the 5th to the 4th position.

The kprobe reads arguments by position, so it must know where `flags` is.
User space counts the parameters of `tcp_recvmsg` in the kernel's BTF (BPF Type Format, the kernel's own type description in `/sys/kernel/btf/vmlinux`).
It then sets the constant `recv_flags_arg5` before it loads the program (`kernelRecvmsgParams` and `recvFlagsArg5` in `internal/probe/tcp/tcp_probe.go`).
Six parameters means the old shape. The code also accepts a newer shape without `addr_len`, where `flags` is still 4th.
If BTF has no answer, the kernel version decides.

## struct msghdr and iov_iter: the application's buffers

- An **iovec** is a pair: a start address in user memory (`iov_base`) and a length (`iov_len`).
- `writev` and `sendmsg` pass an array of iovecs. The kernel treats them as one byte stream, in order.
- `struct msghdr` is the kernel's description of one send or receive. Its field `msg_iter` is an **iov_iter**.
- An **iov_iter** is a cursor over the buffers: what kind they are, where the iovec array is, how many bytes remain (`count`) and how far into the first iovec it is (`iov_offset`).
- The kernel moves the cursor forward as it copies. At return the cursor points past the data.

There are several iterator kinds. Two matter to us:

| Kind | Meaning | Who uses it |
|---|---|---|
| `ITER_UBUF` | one user buffer, no array | single-buffer calls such as `write(2)` and `send(2)`, on Linux 6.0 and later |
| `ITER_IOVEC` | an array of user iovecs | `writev`/`sendmsg`, and `write` before 6.0 |

Other kinds point at kernel memory, not user memory. Our code does not capture them (see "Paths we cannot see").

The struct layout also changed over time: Linux 6.4 renamed the array field from `iov` to `__iov`.
The code handles both with CO-RE (Compile Once, Run Everywhere: field checks that the loader resolves against the running kernel's BTF).

### Why we snapshot up to 4 iovecs at entry

The entry program (`tcp_snapshot_iter`) copies up to 4 non-empty `(base, len)` pairs into a `tcp_call_ctx` entry in `tcp_send_ctx` or `tcp_recv_ctx`.
It does this for three reasons:

1. At return the cursor has moved, so `msg` no longer says where the bytes started.
2. At return the argument registers are gone, so `msg` itself may be unknown.
3. The verifier (the kernel's safety checker for eBPF code) needs a fixed upper bound on loops. The constant is `TCP_MAX_IOV 4`.

The entry program copies no payload. It only records where the payload is.
The return program copies the bytes, once it knows how many are real.

A call with more than 4 iovecs, or more than 16 segments of 16 KiB (`TCP_MAX_SEGMENTS`, 256 KiB), is cut short.
None of its events then carries `Last:1`, so tcap treats the call as incomplete.

## The return value: emit ret bytes, not the requested size

- `tcp_sendmsg` returns how many bytes it queued. That can be fewer than `size`.
- `tcp_recvmsg` returns how many bytes it copied into the buffers. That can be fewer than `len`, and `0` means end of stream.
- The return program reads this value (`ret`). If `ret <= 0` it emits nothing.
- Otherwise it emits exactly the first `ret` bytes of the snapshotted buffers.

Why not the requested size?
Go sockets are **non-blocking**: a call never waits for buffer space.
If the socket's send buffer is nearly full, the kernel takes only part of the data and returns a smaller number. This is a **short write**.
Go's runtime then sends the rest with a new syscall.
If we emitted `size` bytes, the unsent tail would appear twice: once in the short call and again in the retry.

The e2e test proves the rule.
`test/grpc-e2e.sh h2c-sndbuf` gives the client a tiny `SO_SNDBUF` (socket send buffer), so many writes come back short.
In the run, about 200 of about 600 writes were short, and the decoded requests matched what was sent.

On receive, the same rule means the snapshotted buffers hold exactly `ret` valid bytes at return time. The rest of the buffer is old memory.

## Receive flags we skip

The entry program checks `flags` and drops these calls (`tcp_recvmsg_entry`):

| Flag | What it does | Why we skip it |
|---|---|---|
| `MSG_PEEK` | reads bytes but leaves them in the queue | a later read takes the same bytes; capturing both would duplicate them |
| `MSG_ERRQUEUE` | reads the socket's error queue | it is not stream data |
| `MSG_OOB` | reads the TCP urgent byte | the byte is outside the normal stream |
| `MSG_TRUNC` | TCP discards the bytes without copying them | the buffers hold no payload |

Every reject path also deletes any stale context entry of the thread (`tcp_ctx_forget`).

## Paths we cannot see

These paths do not give `tcp_sendmsg`/`tcp_recvmsg` a user buffer, or do not call them at all:

- **sendfile and splice** (also `MSG_SPLICE_PAGES`). The kernel moves pages to the socket without a user buffer. The iterator then points at kernel memory, and our code skips it. A Go `io.Copy` from a file to a connection can use this path.
- **Socket splice on receive, and other `tcp_read_sock` users.**
- **sockmap and kTLS.** These replace the socket's protocol operations, so the calls never enter `tcp_sendmsg`/`tcp_recvmsg`. Some CNIs use sockmap for socket acceleration (check `bpftool prog list` on the node).
- **TCP Fast Open (TFO) data.** Data sent with `MSG_FASTOPEN` goes out with the connect. At that moment the socket has no destination port yet, so our tuple check rejects the call.
- **Zero-copy receive.** `TCP_ZEROCOPY_RECEIVE` and io_uring zero-copy receive map pages to the application instead of copying them.

On these paths no event is emitted and the `Prev` timestamp does not advance.
So nothing reveals the gap to tcap.

## What the TLS source hooks instead

The TLS source (`--source tls`) cannot use the kernel hooks.
At the kernel, the bytes are already encrypted.
Instead, ecapture's gotls module attaches **uprobes**: probes on functions in a user-space binary, here the target's Go executable.

- **Write:** a uprobe on `crypto/tls.(*Conn).writeRecordLocked`. Go calls it with the plaintext of one TLS record, before encryption. The program keeps only application-data records.
- **Read:** there is no uretprobe. ecapture disassembles `crypto/tls.(*Conn).Read`, finds every `RET` instruction in it (`ReadTlsAddrs`, `findRetOffsetsPie` in `internal/probe/gotls/config.go`) and attaches a plain uprobe at each one. At a `RET`, Go has decrypted the data into the caller's buffer, and the return value says how many bytes are valid.

Both functions handle plaintext, so the TLS source sees plaintext.
Each hook has two program variants: `_register` for Go 1.17 and later (arguments in registers) and `_stack` for older Go (arguments on the stack), for example `gotls_write_register` and `gotls_write_stack`.
The names are in `internal/probe/gotls/gotls_probe.go` (`GoTlsWriteFunc`, `GoTlsReadFunc`), and the programs in `kern/gotls_kern.c`.
A uprobe ties the source to Go and to the binary. The kernel hooks work for any language, but only for plaintext.

## How to see this yourself

Run these on a test pod or a laptop, not on a busy production pod. `strace` slows the traced process.

1. Find the target PID. In a `kubectl debug --target` container it is usually `1`.
2. Trace its network and file I/O calls: `strace -f -p <pid> -e trace=network,read,write,writev`.
3. Send one request to the service from another shell.
4. Look at the result after `=` on each `read(...)` or `write(...)` line. That number is the return value, the same `ret` our kretprobe reads.
5. Stop `strace` with Ctrl-C.
6. Repeat step 2 with only `-e trace=network`. Note that the Go program's `read` and `write` calls are now missing.
7. List the process's sockets: `ls -l /proc/<pid>/fd`. Socket fds show as `socket:[<inode>]`.
8. Read the TCP socket table: `cat /proc/<pid>/net/tcp` (IPv6 sockets are in `tcp6`). Addresses and ports are in hex. Match the `inode` column to step 7.
9. Check that the kernel can hook the functions: `grep -wE 'tcp_sendmsg|tcp_recvmsg' /sys/kernel/tracing/available_filter_functions`.
10. Check that BTF exists: `ls -l /sys/kernel/btf/vmlinux`.

## Pitfalls

- `strace -e trace=network` hides `read`/`write`. Go uses exactly those for sockets.
- `/proc/<pid>/net/tcp` lists every TCP socket in the pod's network namespace, not only the process's own. Match by inode.
- A short write is normal. It is not loss. The retry is a new call with a new event chain.
- A `Seg` is not a TCP segment and not a packet. It is a slice of at most 16 KiB of one syscall's bytes.
- The receive hook sees reads, not arrivals. A slow reader makes events late, not lost.
- The invisible paths give no signal. If a service uses `sendfile`, you see gaps that no counter names.
- The kretprobe has a host-wide instance limit. Many threads blocked in reads can make returns go untraced (see `docs/issues/0004-tcp-module-follow-ups.md`).

## Further reading

- [sendmsg(2)](https://man7.org/linux/man-pages/man2/sendmsg.2.html): the send syscalls and `struct msghdr`.
- [recvmsg(2)](https://man7.org/linux/man-pages/man2/recvmsg.2.html): the receive syscalls and their flags.
- [readv(2)](https://man7.org/linux/man-pages/man2/readv.2.html): scatter/gather I/O and `struct iovec`.
- [tcp(7)](https://man7.org/linux/man-pages/man7/tcp.7.html): TCP socket options, including `MSG_TRUNC` and urgent data.
- [The iov_iter interface (LWN)](https://lwn.net/Articles/625077/): how the kernel walks user buffers.
- [Kernel probes (kprobes)](https://docs.kernel.org/trace/kprobes.html): kprobes, kretprobes and `maxactive`.
- [Uprobe-tracer](https://docs.kernel.org/trace/uprobetracer.html): probes on user-space functions.
- [crypto/tls](https://pkg.go.dev/crypto/tls): the Go package the TLS source hooks.
