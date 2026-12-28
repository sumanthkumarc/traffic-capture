# The image, and replaying with goreplay

What ships in the debug image, how its build is configured, and how to
replay a capture with upstream goreplay. For how to build the image
yourself, see [AGENTS.md](../../AGENTS.md#build).

## What the image contains

`debian:bookworm-slim` plus `ca-certificates` (system roots, for a kafka
output with `tls=1` and no `ca=`) and `procps` (`ps`, `pkill`), and in
`/opt/tcap`:

| Path | What |
|---|---|
| `ecapture` | The patched ecapture: by default the fork's release binary (see [AGENTS.md](../../AGENTS.md#where-ecapture-comes-from)); static, libpcap linked in |
| `tcap` | The capture supervisor; static (`CGO_ENABLED=0`) |
| `tcap-decode` | The offline gRPC decoder; static (`CGO_ENABLED=0`) |
| `well-known/` | The well-known protos `tcap-decode` imports, downloaded at build time by `tcap-decode --fetch-well-known <dir>` (a maintenance flag that is not in `--help`; the build fails if any file is missing) |
| `VERSIONS` | What was built, from what (see [AGENTS.md](../../AGENTS.md#where-ecapture-comes-from)) |

There is no `gor` and no libpcap package: tcap runs no gor process, and
replay runs outside the image (see
[Replay with goreplay](#replay-with-goreplay) below). `test/local-e2e.sh`
checks this (`image_has_no_gor`).

Settings come from the environment, or from a file named by `BUILD_ENV`
(copy `build.env.example` to `build.env`, which is gitignored, and keep
real values there):

| Variable | Default | Meaning |
|---|---|---|
| `REGISTRY` | (empty) | Registry host; when set, the image is `$REGISTRY/$IMAGE_REPO:<tag>` |
| `IMAGE_REPO` | `traffic-capture` | Repository within the registry |
| `TAG` | `<yyyymmdd>-v1` | Image tag |
| `GOPROXY` | `https://proxy.golang.org` | Go module proxy for the Go builds (and the build-time `go run` that fetches the well-known protos). `GOSUMDB` is left at its default. |
| `ECAPTURE_BIN` | (unset) | A prebuilt ecapture binary for `<arch>` to copy instead of building or downloading one |
| `ECAPTURE_SRC` | (unset) | Local ecapture source tree: dev mode, see [AGENTS.md](../../AGENTS.md#where-ecapture-comes-from) |
| `ECAPTURE_BUILD_FROM_SOURCE` | (unset) | `1`: pinned mode, clone and compile the fork at `deps.env`'s `ECAPTURE_REF`/`ECAPTURE_SHA` instead of downloading the release |
| `ECAPTURE_RELEASE` | from `deps.env` | The fork release that release mode downloads, e.g. `v2.12.0-tcap.1` |
| `ECAPTURE_RELEASE_SHA256_AMD64`, `ECAPTURE_RELEASE_SHA256_ARM64` | from `deps.env` | The expected sha256 of each arch's release tarball (from the release's `checksum-<release>.txt`). A mismatch, or an empty value, stops the build |
| `ECAPTURE_RELEASE_BASE` | `https://github.com/sumanthkumarc/ecapture/releases/download` (`ECAPTURE_REPO` without `.git`, plus `/releases/download`) | Where release mode downloads `<base>/<release>/<tarball>` from; can point at a mirror of the release assets with the same layout. The value is recorded in `VERSIONS` (`from=`), which ends up in the image and the release archives, so a private mirror's hostname becomes visible there |
| `SKIP_DOCKER` | (unset) | `1`: stop after writing `VERSIONS`, with no image build (for CI's buildx build) |

For `ECAPTURE_RELEASE` and the two `ECAPTURE_RELEASE_SHA256_*` values, a
value already set in the environment (or in `BUILD_ENV`) wins over
`deps.env`; a value set but empty counts as empty and is refused.

## Replay with goreplay

Replay runs on upstream [goreplay](https://github.com/buger/goreplay)
(`gor`), outside this image, reading what tcap wrote: tcap's default
`gor` format is goreplay's request record format, and its file sink
names chunks the way gor's `--output-file` does. For example, on the
replay host, with the chunk files of `--output file:///tmp/capture.gor`
copied there:

```sh
gor --input-file 'capture_*.gor' --output-http https://replay-target.example.com
```

`--input-file` takes a glob, so one flag reads every chunk of a rotated
output (a single chunk, e.g. `capture_0.gor`, works too); gzip-compressed
chunks (`.gz`) are read as such. A kafka output's topic is replayed the
same way with `--input-kafka-host` and `--input-kafka-topic` (tcap writes
each message as gor's `--output-kafka` did, for the `gor` format).

- **Credentials.** Captured requests carry no credential headers (see
  [Security model](security.md#credential-headers-stripped)), so the
  replay must add the target environment's own, e.g.
  `--http-set-header 'Authorization: Bearer <token for the target>'`. Pass
  that from a secret store or an environment variable, not a literal in
  shell history. SigV4 endpoints need each request re-signed, which
  gor's HTTP output does not do: put a signing proxy between gor and the
  endpoint.
- **Missing headers.** Records counted in `hdrUnknown` (a mid-connection
  attach) may lack `Content-Type` or `Host`. If you replay to
  OpenSearch, set or check `Content-Type` on the replay side.
- **gRPC.** gor's HTTP output speaks HTTP/1.1, so it cannot replay gRPC:
  see [Replaying gRPC](cli.md#replaying-grpc).
