# cgroups, service mesh and in-kernel filtering

## What this is

This file explains how tcap picks the right traffic on a busy node.
A node runs many pods, and every pod sends and receives TCP data.
Our kernel hooks see all of it.
Three filters inside the kernel keep only the target app's requests.
The file also explains what a service mesh (Istio) does to a pod's traffic.
The mesh is the reason the old packet capture failed, and the reason the new hooks work.

## Why it matters for tcap

- The cgroup filter is the isolation boundary. Without it, tcap would capture every pod on the node.
- The destination filter and the local-port filter decide which connections tcap reads.
- On a meshed pod, the network packets do not show the real destination. The socket does.
- One case still defeats the destination filter: a redirect at connect time. You need to know when it applies.

## cgroups

### What a control group is

A **control group** (cgroup) is a kernel object that groups processes.
The kernel uses the group to limit and count resources, for example CPU and memory.
Every process belongs to exactly one cgroup in the cgroup v2 tree.
A child process starts in the cgroup of its parent.

**cgroup v2** is the current, single-tree version of cgroups.
It is mounted at `/sys/fs/cgroup`.
Each cgroup is a directory in that tree.
The file `cgroup.procs` in a directory lists the processes in that cgroup.

### How a container maps to a cgroup

The container runtime puts each container in its own cgroup.
So the app container, the Envoy sidecar and your debug container each have a separate cgroup.
The file `/proc/<pid>/cgroup` shows the cgroup of a process.
On cgroup v2 it has one line that starts with `0::`, followed by the path in the tree.

### How tcap finds the target cgroup

1. tcap reads `--target-pid`. The default is `1`.
2. tcap reads `/proc/<target-pid>/cgroup` and takes the path after `0::` (`internal/cgroup.PathOf`).
3. tcap joins that path to `/sys/fs/cgroup`.
4. tcap checks that `cgroup.procs` exists in that directory. If not, it refuses to run (exit `2`), even with `--allow-unlimited`.
5. tcap passes the directory to ecapture as `--cgroup_path`.
6. ecapture checks that the path is on a cgroup v2 filesystem and converts it to a numeric **cgroup id** (`GetCgroupIdFromPath`).
7. ecapture writes the id into the eBPF program as the constant `target_cgroup_id` before it loads the program.

Why is the default PID `1` correct?
`kubectl debug --target=<app-container>` puts the debug container in the app container's **PID namespace**.
A PID namespace is a private numbering of processes.
In that shared namespace the app's first process is PID 1.

Step 4 matters.
Upstream ecapture only logs a warning when the cgroup path is bad, and then filters nothing.
It would capture every cgroup on the node.
tcap refuses before that can happen.

### The kernel-side check

Every time the hook runs, the eBPF code calls the helper `bpf_get_current_cgroup_id()`.
The helper returns the cgroup id of the process that made the system call.
If the id is not `target_cgroup_id`, the hook stops at once (`filter_rejects` in `kern/ecapture.h`).
This check runs first, before the hook reads anything else.

## The three in-kernel filters

The tcp module hooks `tcp_sendmsg` (send) and `tcp_recvmsg` (receive).
These are kernel functions, so every TCP call on the node enters the hook.
The entry program runs the filters in this order (`tcp_call_entry` in `kern/tcp_kern.c`):

| Order | Filter | Data it reads | tcap flag |
|---|---|---|---|
| 1 | cgroup | the caller's cgroup id | `--target-pid` |
| 2 | destination | remote ip:port from `struct sock` | `--dst-host`, `--dst-ip` (sends) |
| 3 | local port | `skc_num` from `struct sock` | `--port` (receives) |

**`struct sock`** is the kernel's record of one socket.
Its common part (`__sk_common`) holds the 4-tuple.
A **4-tuple** is local address, local port, remote address and remote port.
The hook reads the remote address from `skc_daddr` and the remote port from `skc_dport`.
It reads the local port from `skc_num`, which is in host byte order.

The destination filter looks up the remote ip:port in the hash map `tcp_dst_filter`.
The Go package `internal/probe/dstfilter` fills that map.
It resolves `--dst-host` to IPv4 addresses at start and again every `--resolve-interval`.
It adds new addresses and never removes old ones.

The local-port filter looks up the local port in the hash map `tcp_local_ports`.
For a server socket, the local port is the listening port, so `--port 6060` selects the app's inbound connections.

With both `--port` and `--dst-*`, sends use only the destination filter and receives use only the local-port filter.
One socket never matches both.

### Why filtering in the kernel keeps CPU low

Nearly every call on the node belongs to another cgroup.
The hook rejects those calls at the cgroup check.
It does not read their socket, and it copies no payload for them.
For calls that pass, the entry program stores only pointers to the user buffers.
The return program copies the bytes once, and only for the calls that passed.
So user space receives only the traffic you asked for.
The alternative is to copy every TCP payload on the node to user space and filter there.
That would cost CPU on every call of every pod.

## How a service mesh changes a pod's traffic

A **service mesh** is a layer that manages traffic between services.
Istio is one example.
It adds a **sidecar**: an extra container in every pod.
In Istio the sidecar runs **Envoy**, a network proxy.
Envoy handles mTLS, retries and routing, so the app does not have to.

### istio-init sets NAT rules

Before the app starts, an init container called `istio-init` sets **NAT** rules in the pod's network namespace.
NAT (network address translation) rewrites the addresses in packets.
On one meshed application pod in our staging cluster, `istio-init` runs:

```
istio-iptables -p 15001 -z 15006 -u 1337 -m REDIRECT -i '*' -b '*' --native-nftables
```

| Argument | Meaning |
|---|---|
| `-p 15001` | Send outbound traffic to Envoy port 15001. |
| `-z 15006` | Send inbound traffic to Envoy port 15006. |
| `-u 1337` | Do not redirect traffic from user id 1337 (Envoy itself), so Envoy does not loop. |
| `-m REDIRECT` | Use the `REDIRECT` NAT target for inbound traffic. |
| `-i '*'` | Redirect outbound traffic to all IP ranges. |
| `-b '*'` | Redirect inbound traffic on all ports. |
| `--native-nftables` | Write the rules with nftables, the newer firewall framework, instead of iptables. |

`REDIRECT` is a NAT target.
It changes a packet's destination to a port on the local machine.

### The inbound path

A client connects to the pod IP on port 6060.
NAT redirects the connection to Envoy on port 15006.
Envoy ends the client's mTLS, so it now has plaintext.
Envoy opens a new connection to the app on port 6060.
That new connection comes from `127.0.0.6`, a loopback address Istio uses for this hop.
The app reads plaintext, and our receive hook sees that read.

```mermaid
flowchart LR
  C[client] -->|mTLS to pod IP:6060| N1[NAT REDIRECT]
  N1 --> E[Envoy :15006<br/>ends mTLS]
  E -->|plaintext, from 127.0.0.6| A[app :6060]
  A --> R[(tcp_recvmsg<br/>our recv hook)]
  P1{{"pcap on eth0:<br/>encrypted bytes"}} -.-> N1
  P2{{"pcap on lo:<br/>plaintext from 127.0.0.6"}} -.-> A
```

### The outbound path

The app calls `connect()` to the real destination, for example a service VIP and port.
A **VIP** (virtual IP) is an address that no single machine owns, such as a Kubernetes ClusterIP.
The kernel stores that destination in the app's `struct sock` at connect time.
The app writes; our send hook reads the destination from the socket.
Then the packet leaves the socket, and NAT redirects it to Envoy on port 15001.
Envoy adds mTLS and connects to the upstream.
Envoy runs as user 1337, so its own connection is not redirected again.

```mermaid
flowchart LR
  A["app connect(dst)"] --> S["struct sock<br/>holds dst"]
  S --> H[(tcp_sendmsg<br/>our send hook<br/>reads dst)]
  H --> N[NAT REDIRECT]
  N --> E[Envoy :15001<br/>adds mTLS]
  E --> U[upstream]
  P1{{"pcap on lo:<br/>sees 127.0.0.1:15001"}} -.-> N
  P2{{"pcap on eth0:<br/>encrypted bytes"}} -.-> U
```

### mTLS is not a problem for the plain source

Envoy terminates the mesh's mTLS (mutual TLS: both sides present certificates).
So the app sends and receives plaintext.
The plain source hooks the app's own socket calls, so it sees that plaintext.
That is more than a packet capture on `eth0` shows.

## Why the old packet capture failed

The old plain path used gor with **libpcap** (pcap).
pcap copies packets from a network device, such as `eth0` or `lo`.

- **Outbound.** NAT rewrites the packet, not the socket. pcap sees packets after NAT. On `lo` every outbound call looks like a call to `127.0.0.1:15001`. The real destination survives only in the connection-tracking table, which Envoy reads and pcap cannot. On `eth0` the destination is back, but the bytes are encrypted.
- **Inbound.** The plaintext exists only on the Envoy-to-app hop, so pcap had to listen on `lo`.
- **No loss signal.** A dropped packet gave a shorter message with no mark.

## Why the kprobe path works

The kprobe reads the socket, not the packet.
`connect()` sets the destination in `struct sock`.
NAT never changes it.
So `--dst-host <svc>:<port>` matches the address the app connected to.
The same reasoning should hold for kube-proxy's NAT from a ClusterIP to a backend pod: the socket keeps the ClusterIP.
This follows from how NAT works; it was not tested here.

### The case that still defeats `--dst-host`: connect-time redirect

Some networking plugins change the destination inside `connect()` itself.
They attach an eBPF program to the cgroup `connect4` hook.
Cilium's kube-proxy replacement (socket load balancing) is one example.
The socket then holds the rewritten address, for example a backend pod IP.
`--dst-host <service>` resolves to the service address, so it matches nothing.
The capture stays idle.

Workarounds:

- Use `--dst-ip` with the rewritten address.
- Or capture inbound with `--port` on the receiving pod.

This case is untested locally.

## What the receive side sees on a meshed pod

The app's accepted socket has local port 6060 and remote address `127.0.0.6`.
The local-port filter checks only the local port, so it still matches.
The client's real address is not in the socket, so do not filter by client IP.
Envoy is a separate container with its own cgroup, so the cgroup filter excludes it.
Envoy's sockets also use other ports.
So tcap reads each request once, at the app.

## A shared-node concern: the kretprobe slot limit

Filters run inside the hook, so they cannot stop the hook from running.
A **kretprobe** (a hook on a function's return) takes one slot from a fixed, host-wide pool at every entry.
That happens for every process on the node, even calls the cgroup filter then rejects.
Another pod with many threads blocked in reads can use up the pool.
Our returns are then skipped with no "samples lost" line.
[01](01-ebpf-and-probes.md#kretprobe) explains kretprobes.
[02](02-ftrace-trampolines-fentry-fexit.md#the-open-issue-and-how-fexit-removes-it) explains the limit and the fexit fix.
The issue is tracked in [`docs/issues/0004`](../issues/0004-tcp-module-follow-ups.md).

## How to check a pod yourself

These steps use placeholders.
Replace `<ns>`, `<pod>`, `<app-container>` and `<image-with-shell>` with your own values.

1. Read the istio-init arguments:
   `kubectl get pod -n <ns> <pod> -o jsonpath='{.spec.initContainers[?(@.name=="istio-init")].args}'`
2. Compare the output with the table in "istio-init sets NAT rules".
3. Start a debug container that shares the app's PID namespace:
   `kubectl debug -n <ns> <pod> -it --profile=sysadmin --target=<app-container> --image=<image-with-shell> -- sh`
4. Show the app's cgroup: `cat /proc/1/cgroup`.
5. Show your own cgroup: `cat /proc/self/cgroup`. It must differ from step 4.
6. Print the app's IPv4 socket table: `cat /proc/1/net/tcp`.
7. Print the app's IPv6 socket table: `cat /proc/1/net/tcp6`.
8. Find the `local_address` column. Each entry is `ADDRESS:PORT` in hex.
9. Decode the port. It is plain hex: `17AC` is 6060, `1F90` is 8080, `3A9E` is 15006, `3A99` is 15001.
10. Decode the IPv4 address. On little-endian machines (x86-64 and arm64 Linux) its bytes are reversed: `0600007F` is `127.0.0.6`.
11. Find rows whose local port is `17AC` and whose `rem_address` is `0600007F`. These are Envoy's inbound connections to the app.
12. In `tcp6`, look for `0000000000000000FFFF00000600007F`. That is `127.0.0.6` on a dual-stack socket.
13. Check the `st` column. `0A` means listening; `01` means connected.

## Pitfalls

- **Wrong `--target-pid`.** The cgroup filter uses the target's container. A wrong PID captures the wrong container, or tcap refuses.
- **Whole container, not one process.** The filter is per cgroup. Every process in the app container is captured, not only PID 1.
- **`--dst-host` without a port.** The plain source needs `host:port`. Without it, tcap exits `2`.
- **Connect-time redirect.** With a cgroup `connect4` hook, `--dst-host` captures nothing. Use `--dst-ip` or `--port`.
- **Client IP on a meshed pod.** The app sees `127.0.0.6`, not the client.
- **Mesh without istio-init.** Some installs, such as the Istio CNI plugin, set the rules another way. Then the jsonpath in step 1 prints nothing.
- **Shared node load.** Blocking-read programs anywhere on the node can exhaust kretprobe slots.

## Further reading

- [cgroups(7)](https://man7.org/linux/man-pages/man7/cgroups.7.html)
- [Istio architecture](https://istio.io/latest/docs/ops/deployment/architecture/)
- [Istio application requirements](https://istio.io/latest/docs/ops/deployment/application-requirements/)
- [tcp(7)](https://man7.org/linux/man-pages/man7/tcp.7.html)
- [Kernel probes (kprobes)](https://docs.kernel.org/trace/kprobes.html)
- [BPF hash maps](https://docs.kernel.org/bpf/map_hash.html)
- [Cilium BPF reference guide](https://docs.cilium.io/en/stable/reference-guides/bpf/)
- Repo: README "Plain source" and [`docs/issues/0002`](../issues/0002-plaintext-socket-probe.md)
