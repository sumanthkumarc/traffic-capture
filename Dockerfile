# Debug image for traffic-capture: ecapture (CO-RE eBPF), the tcap supervisor CLI, and
# the offline gRPC decoder tcap-decode with the well-known protos it imports
# (well-known/, used automatically when --well-known-path is unset). Built by build.sh;
# never pushed from there. There is no gor here: replay runs on upstream goreplay
# outside this image, reading the files tcap writes (README, "Replay with goreplay").
#
# One file for every arch: the build context is dist/, which holds one directory per
# arch (dist/amd64/, dist/arm64/), and TARGETARCH picks the directory. buildx sets
# TARGETARCH from --platform; build.sh also passes --build-arg TARGETARCH=<arch> so a
# plain `docker build` works the same way.
#
# All three binaries are static (ecapture links libpcap in statically; tcap and
# tcap-decode are built with CGO_ENABLED=0), so the base image adds only
# ca-certificates (system roots for a kafka output with tls=1 and no ca=) and procps
# (ps/pkill for operators and the e2e scripts).
#
# `kubectl debug -- cmd` always overrides the image command, so there is no
# ENTRYPOINT here -- operators run ./ecapture, ./tcap or ./tcap-decode explicitly.
FROM debian:bookworm-slim
ARG TARGETARCH

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/tcap
COPY ${TARGETARCH}/ecapture ${TARGETARCH}/tcap ${TARGETARCH}/tcap-decode ${TARGETARCH}/VERSIONS ./
COPY ${TARGETARCH}/well-known/ ./well-known/

CMD ["./tcap", "--help"]
