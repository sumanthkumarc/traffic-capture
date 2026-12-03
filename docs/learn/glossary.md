# Glossary

One sentence per term, in alphabetical order.
Each entry links to the concept file that explains it, or to an outside reference.
The concept files are [01](01-ebpf-and-probes.md), [02](02-ftrace-trampolines-fentry-fexit.md), [03](03-kernel-hook-points-sendmsg-recvmsg.md), [04](04-from-events-to-records.md) and [05](05-cgroups-service-mesh-and-filtering.md).

**127.0.0.6.** The loopback source address Envoy uses when it opens the inbound connection to the app, so the app's socket table shows it as the remote address on the app's own port ([05](05-cgroups-service-mesh-and-filtering.md#the-inbound-path)).

**4-tuple.** The four values that identify one TCP connection (local address, local port, remote address, remote port), which the tcp module reads from `struct sock` ([05](05-cgroups-service-mesh-and-filtering.md#the-three-in-kernel-filters)).

**adapter.** tcap's in-process stage that takes ecapture's events, orders them per connection, parses HTTP/1.1, HTTP/2 and gRPC, strips credential headers and hands records to the sinks ([04](04-from-events-to-records.md#the-adapter)).

**available_filter_functions.** The file `/sys/kernel/tracing/available_filter_functions`, which lists the kernel functions ftrace can patch, and so the functions a BPF trampoline can attach to ([02](02-ftrace-trampolines-fentry-fexit.md#ftrace)).

**BPF map.** A key-value store in the kernel that eBPF programs and user space can both read and write ([01](01-ebpf-and-probes.md#maps)).

**BPF trampoline.** Code the kernel generates and installs at a function's ftrace spot, which calls BPF programs before (fentry) and after (fexit) the function with its real arguments and return value ([02](02-ftrace-trampolines-fentry-fexit.md#the-bpf-trampoline)).

**bpftool.** The command-line tool from the kernel source tree that lists and inspects BPF programs, maps and BTF, and reports kernel BPF features with `bpftool feature probe` ([02](02-ftrace-trampolines-fentry-fexit.md#how-to-re-check-another-cluster)).

**BTF.** BPF Type Format: compact type information about the running kernel (structs and function signatures), published at `/sys/kernel/btf/vmlinux`, which CO-RE and fentry/fexit need ([kernel docs](https://docs.kernel.org/bpf/btf.html)).

**cgroup.** A control group: a kernel group of processes for resource limits and accounting, and the boundary tcap uses to capture only the target container ([05](05-cgroups-service-mesh-and-filtering.md#what-a-control-group-is)).

**cgroup v2.** The single-tree cgroup hierarchy mounted at `/sys/fs/cgroup`, where `/proc/<pid>/cgroup` shows a process's path on the line that starts with `0::` ([05](05-cgroups-service-mesh-and-filtering.md#how-tcap-finds-the-target-cgroup)).

**CO-RE.** Compile Once, Run Everywhere: the eBPF program is built once, and the loader adjusts its struct field offsets to the running kernel's BTF ([CO-RE reference guide](https://nakryiko.com/posts/bpf-core-reference-guide/)).

**connect-time redirect (connect4).** An eBPF program on the cgroup `connect4` hook that rewrites the destination inside `connect()`, as Cilium's kube-proxy replacement does, so the socket holds the rewritten address and `--dst-host <service>` matches nothing ([05](05-cgroups-service-mesh-and-filtering.md#the-case-that-still-defeats---dst-host-connect-time-redirect)).

**debug container.** The container `kubectl debug` adds to a running pod, which shares the pod's network namespace and, with `--target`, the app container's PID namespace ([README](../../README.md#security-model)).

**decoder.** The code that turns a connection's bytes into request records: HTTP/1.1 and HTTP/2 are built in, and other protocols plug in as registered decoders ([04](04-from-events-to-records.md#protocol-detection)).

**decoder registry.** The list of protocol decoders that packages add with `adapter.RegisterDecoder` from their `init()`, from which `--proto` selects one ([README](../../README.md#adding-a-protocol-decoder)).

**dstfilter.** The Go package `internal/probe/dstfilter` in the ecapture fork, shared by the gotls and tcp modules, that parses `--dst` and `--dst-host`, resolves hosts to IPv4 addresses and loads ip:port keys into the kernel's destination hash map ([05](05-cgroups-service-mesh-and-filtering.md#the-three-in-kernel-filters)).

**e2e modes.** The modes of `test/grpc-e2e.sh`: `grpcs` (gRPC over TLS on the tls source), `h2c` (plain source, inbound by `--port`, plus a SIGTERM check), `h2c-out` (outbound by `--dst-host` and inbound at the same time, which must agree), `h2c-sndbuf` (short writes forced by a tiny `SO_SNDBUF`), `h2c-kprobe` (`h2c` on the forced kprobe route) and `blocked-readers` (200 threads blocked in `read(2)`, on both hook routes) ([README](../../README.md#tests)).

**eBPF.** A Linux kernel feature that runs small, verified programs inside the kernel when an event happens, for example when a kernel function is called ([ebpf.io](https://ebpf.io/what-is-ebpf/)).

**ecapture.** The open-source eBPF capture tool that tcap runs as its only child process, in a fork that carries our patches and the new tcp module ([gojue/ecapture](https://github.com/gojue/ecapture)).

**encoder.** The part of an output that turns a record into bytes in one format, `gor` or `jsonl`, chosen by `--format` or `?format=` ([04](04-from-events-to-records.md#encoders)).

**Envoy.** The network proxy that runs in Istio's sidecar container and handles the pod's inbound and outbound traffic, including mTLS ([Istio architecture](https://istio.io/latest/docs/ops/deployment/architecture/)).

**ephemeral container.** The kind of container `kubectl debug` adds to a running pod, which cannot be removed and stays in the pod spec, stopped, until the pod is replaced ([README](../../README.md#stop-and-clean-up)).

**exit codes.** tcap exits `0` on a clean stop, `1` on a runtime failure or possible loss (an output close error, `sinkErrors` > 0, an adapter error, ecapture stopping on its own) and `2` on a usage error or a failed preflight check ([04](04-from-events-to-records.md#exit-codes)).

**fentry/fexit.** BPF programs that a trampoline calls at a kernel function's entry (fentry) and at its return (fexit), where fexit sees the arguments and the return value together, the tcp module's default route where the kernel supports it, with the kprobe pair as the fallback ([02](02-ftrace-trampolines-fentry-fexit.md#the-bpf-trampoline)).

**foreignConns.** The stats counter of connections to tcap's loopback event listener that tcap closed because the ecapture child it started did not hold them ([README](../../README.md#the-stats-line)).

**franz-go.** The Go Kafka client library that tcap's kafka sink uses ([twmb/franz-go](https://github.com/twmb/franz-go)).

**frozen identity.** The fixed HTTP accounting rule `emitted + lost + outOfOrder + partial == requests` (plus `authMismatch` on the TLS source), which holds when `uncountableTails == 0` and which registered decoders never change, because they keep their own `ext*` counters ([04](04-from-events-to-records.md#counting-the-accounting-identity)).

**ftrace.** The kernel's function tracer, which turns a patchable spot at the start of most kernel functions into a call at run time ([kernel docs](https://docs.kernel.org/trace/ftrace.html)).

**gor format.** goreplay's request record format: a header line `type id timestamp latency`, the raw request, then a separator line, which upstream gor can replay ([buger/goreplay](https://github.com/buger/goreplay)).

**gotls module.** ecapture's module for Go TLS, which attaches a uprobe on `crypto/tls.(*Conn).writeRecordLocked` for writes and plain uprobes at every `RET` instruction of `crypto/tls.(*Conn).Read` for reads (no uretprobe), so it sees plaintext inside the Go binary ([03](03-kernel-hook-points-sendmsg-recvmsg.md#what-the-tls-source-hooks-instead)).

**gRPC.** An RPC framework that sends each call as an HTTP/2 request whose body holds length-prefixed messages ([gRPC over HTTP/2](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)).

**gRPC envelope.** The 5-byte prefix before each gRPC message: a 1-byte compressed flag and a 4-byte message length ([gRPC over HTTP/2](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)).

**h2c.** HTTP/2 sent over plain TCP, with no TLS, which the plain source can capture ([RFC 9113](https://www.rfc-editor.org/rfc/rfc9113)).

**hook.** A point in the kernel or in a program where an eBPF program can attach and run ([01](01-ebpf-and-probes.md#hook-types)).

**hooks=.** The plain source's stats-line field (after `direction=`) naming the hook route ecapture tcp attached: `fexit` (fentry/fexit on a BPF trampoline, no return-slot pool), `kprobe` (kprobe/kretprobe, where reads can be dropped silently when the host-wide kretprobe pool is exhausted, and tcap warns) or `unknown` until ecapture has logged it; set by `--plain-hook` ([README](../../README.md#plain-source)).

**HPACK.** HTTP/2's header compression, which keeps a dynamic table per connection, so a capture that attaches mid-connection misses earlier entries and waits for a clean boundary ([RFC 7541](https://www.rfc-editor.org/rfc/rfc7541)).

**HTTP/1.1.** The text-based HTTP version, where each request is a request line, header lines and an optional body ([04](04-from-events-to-records.md#http11-parsing)).

**HTTP/2.** The binary HTTP version that sends requests as frames on numbered streams over one connection ([RFC 9113](https://www.rfc-editor.org/rfc/rfc9113)).

**iovec/iov_iter.** An iovec is one address-and-length pair that names a user buffer, and an iov_iter is the kernel's cursor over a list of them (or over a single user buffer) inside `struct msghdr` ([LWN: the iov_iter interface](https://lwn.net/Articles/625077/)).

**iptables REDIRECT.** A NAT target that changes a packet's destination to a port on the local machine, which Istio uses to send a pod's traffic to Envoy ([05](05-cgroups-service-mesh-and-filtering.md#istio-init-sets-nat-rules)).

**istio-init.** Istio's init container that runs `istio-iptables` before the app starts, to set NAT rules that send the pod's inbound traffic to Envoy port 15006 and its outbound traffic to port 15001 ([05](05-cgroups-service-mesh-and-filtering.md#istio-init-sets-nat-rules)).

**JIT.** The kernel's just-in-time compiler, which turns verified eBPF bytecode into native machine code ([01](01-ebpf-and-probes.md#the-jit)).

**JSONL.** JSON Lines, one JSON object per line, the format tcap's `jsonl` encoder writes for k6 and other tools ([README](../../README.md#jsonl-output-k6-and-general-tooling)).

**k6.** Grafana's load-testing tool, which can replay tcap's JSONL output ([k6 docs](https://grafana.com/docs/k6/latest/)).

**Kafka.** A distributed message log organised in topics, to which tcap's kafka sink writes one message per record, keyed by connection ([README](../../README.md#output-sinks)).

**kernel floor.** The oldest kernel the plain source accepts, Linux 5.5 with BTF at `/sys/kernel/btf/vmlinux`, below which tcap refuses to run (exit `2`) ([README](../../README.md#plain-source)).

**kprobe.** A dynamic hook on the entry of a kernel function, which the tcp module puts on `tcp_sendmsg` and `tcp_recvmsg` ([01](01-ebpf-and-probes.md#kprobe)).

**kretprobe.** A hook on a kernel function's return, which takes one instance from a fixed, host-wide pool at every entry to remember the return address, and skips the return when the pool is empty ([01](01-ebpf-and-probes.md#kretprobe)).

**kTLS/sockmap.** kTLS is TLS done inside the kernel and sockmap is a BPF map that redirects socket data, and both replace the socket's send and receive operations, so their bytes never reach `tcp_sendmsg` or `tcp_recvmsg` as user buffers ([03](03-kernel-hook-points-sendmsg-recvmsg.md#paths-we-cannot-see)).

**Last/Seg/Prev.** Event fields where `Seg` is the segment index within one call, `Last:1` marks the segment that ends at `ret`, and `Prev` is the timestamp of the previous call on the same socket, process and direction ([04](04-from-events-to-records.md#segments)).

**libpcap/pcap.** The packet-capture library that copies packets from a network device, which the old plain path used through gor and which sees packets only after NAT ([05](05-cgroups-service-mesh-and-filtering.md#why-the-old-packet-capture-failed)).

**LRU hash map.** A hash map that evicts the least recently used entry when it is full, used by the tcp module for `tcp_last_io` and the in-flight call maps ([docs.ebpf.io](https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_LRU_HASH/)).

**maxactive.** The size of a kretprobe's instance pool; ebpfmanager v0.6.0 does not pass one to the kernel, so the default max(10, 2 × CPUs) applies on the kprobe route (the fexit route has no such pool) ([02](02-ftrace-trampolines-fentry-fexit.md#the-open-issue-and-how-fexit-removes-it)).

**MSG_PEEK.** A receive flag that reads data without consuming it, so the tcp module skips such reads and captures the bytes once, at the read that consumes them ([03](03-kernel-hook-points-sendmsg-recvmsg.md#receive-flags-we-skip)).

**msghdr.** The kernel struct that describes one send or receive call, whose `msg_iter` field (an iov_iter) points at the caller's buffers ([sendmsg(2)](https://man7.org/linux/man-pages/man2/sendmsg.2.html)).

**mTLS.** Mutual TLS, where both ends present certificates, which an Istio sidecar adds and removes so the app sends and receives plaintext ([05](05-cgroups-service-mesh-and-filtering.md#mtls-is-not-a-problem-for-the-plain-source)).

**NAT.** Network address translation: the kernel rewrites the addresses or ports in packets as they pass, but never the socket that sent them ([05](05-cgroups-service-mesh-and-filtering.md#istio-init-sets-nat-rules)).

**nftables.** The newer Linux packet-filtering framework that replaces iptables, which Istio uses when `istio-iptables` runs with `--native-nftables` ([05](05-cgroups-service-mesh-and-filtering.md#istio-init-sets-nat-rules)).

**non-blocking I/O.** A socket mode where a call returns at once with what it could do instead of waiting, which Go's net package uses, so a short write is followed by a new call ([03](03-kernel-hook-points-sendmsg-recvmsg.md#the-return-value-emit-ret-bytes-not-the-requested-size)).

**OrbStack VM.** The local arm64 Linux virtual machine that OrbStack runs on a Mac, used here for the Docker-based e2e scripts and for recording fixtures ([README](../../README.md#tests)).

**per-CPU array.** An array map with one copy of each value per CPU, so a program updates its own CPU's copy with no lock, used for `tcp_drops` and the event scratch space ([01](01-ebpf-and-probes.md#maps)).

**perf buffer.** A per-CPU ring buffer (`BPF_MAP_TYPE_PERF_EVENT_ARRAY`) that carries events from eBPF programs to user space, called `events` in the tcp module ([docs.ebpf.io](https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_PERF_EVENT_ARRAY/)).

**PID namespace.** A private numbering of processes, which `kubectl debug --target` shares with the app container so the app is PID 1 and `--target-pid` defaults to `1` ([05](05-cgroups-service-mesh-and-filtering.md#how-tcap-finds-the-target-cgroup)).

**PID/TGID.** The value `bpf_get_current_pid_tgid()` returns, with the process id (the kernel's TGID, thread group id) in the high 32 bits and the thread id (the kernel's PID) in the low 32 bits, which keys the in-flight call maps ([01](01-ebpf-and-probes.md#why-we-need-both-an-entry-hook-and-a-return-hook)).

**plain source.** `tcap --source plain`, which captures cleartext HTTP/1.1 and h2c from a program in any language through the tcp module ([README](../../README.md#plain-source)).

**resync.** The adapter dropping buffered bytes until it finds a request or frame boundary again, for example after a mid-stream attach or a hole in the byte stream ([04](04-from-events-to-records.md#counting-the-accounting-identity)).

**resyncDrops.** The stats counter of byte drops made while resyncing, which on HTTP/1.1 is the only sign of a hole ([README](../../README.md#the-stats-line)).

**return value (ret).** The number of bytes `tcp_sendmsg` queued or `tcp_recvmsg` copied, which is exactly what the tcp module emits, never the requested size ([03](03-kernel-hook-points-sendmsg-recvmsg.md#the-return-value-emit-ret-bytes-not-the-requested-size)).

**samples lost.** ecapture's `Perf buffer full, samples lost` log line, after which tcap taints all connections and counts the requests in flight as `lost` ([01](01-ebpf-and-probes.md#the-perf-buffer)).

**sendfile/splice.** System calls that move data between a file or pipe and a socket inside the kernel, with no user buffer, so the tcp module cannot see those bytes ([03](03-kernel-hook-points-sendmsg-recvmsg.md#paths-we-cannot-see)).

**service mesh.** An infrastructure layer, such as Istio, that routes and secures traffic between services through a proxy next to each app ([Istio architecture](https://istio.io/latest/docs/ops/deployment/architecture/)).

**short write.** A send call that queues fewer bytes than asked, after which the program sends the rest with a new call, as the `h2c-sndbuf` e2e mode forces on purpose ([03](03-kernel-hook-points-sendmsg-recvmsg.md#the-return-value-emit-ret-bytes-not-the-requested-size)).

**sidecar.** An extra container in the same pod as the app, which in Istio runs Envoy ([Istio application requirements](https://istio.io/latest/docs/ops/deployment/application-requirements/)).

**sink.** An output destination of tcap (file, stdout or kafka), chosen by the scheme of an `--output` URL ([04](04-from-events-to-records.md#sinks)).

**SO_SNDBUF.** A socket option that sets the size of the kernel send buffer, where a tiny value forces short writes ([socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html)).

**struct sock.** The kernel's record of one socket, whose common part holds the 4-tuple, with the destination set at `connect()` and never changed by NAT ([05](05-cgroups-service-mesh-and-filtering.md#the-three-in-kernel-filters)).

**sysadmin profile.** `kubectl debug --profile=sysadmin`, which makes the debug container privileged so tcap can load eBPF programs and set its own cgroup limits ([README](../../README.md#usage)).

**system call.** The interface a program uses to ask the kernel to do work, for example `write(2)` or `read(2)` ([03](03-kernel-hook-points-sendmsg-recvmsg.md#system-calls-in-one-minute)).

**tcp module.** Our new ecapture module, `ecapture tcp`, which puts a kprobe and a kretprobe on each of `tcp_sendmsg` and `tcp_recvmsg` and filters in the kernel by cgroup, destination or local port ([03](03-kernel-hook-points-sendmsg-recvmsg.md#the-probes-we-attach)).

**tcp_recvmsg.** The kernel function that copies received TCP data into the caller's buffers, reached by the read family of calls (read, readv, recv, recvfrom, recvmsg) on a normal TCP socket ([03](03-kernel-hook-points-sendmsg-recvmsg.md#receive-path)).

**tcp_sendmsg.** The kernel function that queues the caller's data for sending on a TCP socket, reached by the write family of calls (write, writev, send, sendto, sendmsg) on a normal TCP socket ([03](03-kernel-hook-points-sendmsg-recvmsg.md#send-path)).

**TLS.** Transport Layer Security, the protocol that encrypts a connection, whose plaintext the tls source reads inside Go's `crypto/tls` before encryption ([crypto/tls](https://pkg.go.dev/crypto/tls)).

**tls source.** `tcap --source tls`, the default, which captures a Go client's outgoing HTTPS through the gotls module ([README](../../README.md)).

**tracing program type.** `BPF_PROG_TYPE_TRACING`, the program type of fentry and fexit programs, which attach through a BPF trampoline ([docs.ebpf.io](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_TRACING/)).

**truncated.** The stats counter of ecapture events whose declared length was larger than the data they carried, whose requests are dropped and never emitted ([README](../../README.md#the-stats-line)).

**uncountableTails.** The HTTP/2 stats counter of finished connections where a dropped write may have carried a request that no counter can see, which should be `0` at the end of a normal run ([README](../../README.md#the-stats-line)).

**uprobe/uretprobe.** A uprobe is a hook on an instruction in a user-space binary and a uretprobe is its return-side version, but the gotls module uses only plain uprobes: one on `writeRecordLocked` and one at each `RET` instruction of `Read` ([01](01-ebpf-and-probes.md#uprobe-and-uretprobe)).

**verifier.** The kernel check that proves an eBPF program safe before it loads (bounded loops, in-bounds memory), with a limit of 1,000,000 instructions per program ([kernel docs](https://docs.kernel.org/bpf/verifier.html)).

**VIP.** A virtual IP that no single machine owns, such as a Kubernetes ClusterIP or the stable address an Istio-fronted host resolves to ([05](05-cgroups-service-mesh-and-filtering.md#the-outbound-path)).

**vmlinux.h.** A C header with every kernel type, generated from BTF, that eBPF programs include instead of kernel headers, bundled per architecture in the fork's `kern/bpf/<arch>/` ([BPF CO-RE](https://nakryiko.com/posts/bpf-portability-and-co-re/)).
