# Build environment for ecapture (CO-RE eBPF bytecode + Go binary with static libpcap).
FROM golang:1.26-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang llvm lld libelf-dev pkgconf bpftool cmake flex bison make git file zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
