# Learn: the concepts behind tcap

These pages teach the ideas behind the capture tool, from the kernel up. They are
written for an operator with DevOps or sysadmin experience and no kernel background.
Each page defines its terms on first use, shows the flow in a diagram, lists the
pitfalls we met, and ends with links for deeper reading.

Read them in order the first time. Use the glossary afterwards for quick lookups.

| # | Page | What you learn |
|---|------|----------------|
| 1 | [eBPF and probes](01-ebpf-and-probes.md) | What eBPF is, what the verifier checks, maps and the perf buffer, kprobe and kretprobe, uprobes, why we hook both entry and return, and the kretprobe slot pool. |
| 2 | [ftrace, trampolines, fentry and fexit](02-ftrace-trampolines-fentry-fexit.md) | How ftrace patches kernel functions, what BTF and CO-RE are, how a BPF trampoline works, why fexit removes the slot limit, and how to check a cluster for support. |
| 3 | [Kernel hook points: tcp_sendmsg and tcp_recvmsg](03-kernel-hook-points-sendmsg-recvmsg.md) | How socket system calls reach the two functions we hook, the buffers the kernel sees, why we emit the return count, which receive flags we skip, which paths are invisible, and what the TLS source hooks instead. |
| 4 | [From events to records](04-from-events-to-records.md) | The event fields, how the adapter orders and decodes HTTP/1.1, HTTP/2 and gRPC, credential stripping, the accounting identity, sinks, encoders and exit codes. |
| 5 | [cgroups, service mesh and filtering](05-cgroups-service-mesh-and-filtering.md) | How tcap finds the target container, the three in-kernel filters, what Istio does to a pod's traffic, why packet capture failed and kprobes work, and the one case that still defeats `--dst-host`. |
| - | [Glossary](glossary.md) | One sentence per term, with a link to the page that explains it. |

## How these pages relate to the rest of the repo

- The [README](../../README.md) is the quick-start guide; [docs/reference/](../reference/)
  is the full reference: flags, the stats line, exit codes, build and replay.
- [docs/issues/0002](../issues/0002-plaintext-socket-probe.md) is the design argument for the plaintext socket probe.
- [docs/issues/0004](../issues/0004-tcp-module-follow-ups.md) tracks the open kernel-side follow-ups, including the kretprobe slot limit that page 2 explains.

## Diagrams

Diagrams use Mermaid fenced blocks. GitHub renders them. In an editor without
Mermaid support, read the node labels top to bottom; the arrows show the order.
