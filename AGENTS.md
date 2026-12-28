# AGENTS.md

This file is for contributors — human or AI agent — building, testing, or
changing this repo. If you just want to run `tcap`, read
[README.md](README.md) instead.

## Repo layout

| Path | Purpose |
|---|---|
| `cmd/tcap` | The `tcap` CLI entrypoint, plus the `tcap validate` subcommand. |
| `cmd/tcap-decode` | The offline gRPC-to-JSON decoder binary. |
| `internal/adapter` | Turns ecapture's events into finished request records: HTTP/1.1 and HTTP/2 (incl. gRPC) reassembly, HPACK decoding, credential-header stripping. The largest package. |
| `internal/cgroup` | Cgroup/CPU-limit helpers (reading cgroup files, applying self-limits). |
| `internal/grpcdecode` | gRPC decoding support, used only by `tcap-decode`. |
| `internal/h2` | The parts of HTTP/2 decoding the capture path can't take as-is from `golang.org/x/net/http2`; see its `doc.go` for why. |
| `internal/record` | The captured record types every output encoder consumes. |
| `internal/sink` | The output layer: a URL-based driver/encoder registry (file, gor, jsonl, kafka, stdout). |
| `internal/supervisor` | The actual CLI: flag parsing, process supervision, and the capture lifecycle (self-limits, ecapture, the adapter, the sinks, ordered shutdown). Has linux/non-linux split files (`peer_linux.go`/`peer_other.go`, `sysproc_linux.go`/`sysproc_other.go`). |
| `internal/validate` | Validates goreplay record files for `tcap validate`. |
| `ecapture/` | NOT vendored ecapture source — just `build-ecapture.sh` and `Dockerfile.builder`, used by `build.sh` in dev/pinned source-build modes. The real ecapture source is cloned on demand. |
| `test/` | e2e shell/Python scripts and Go benchmark harnesses — not Go unit tests (those live beside the code as `*_test.go`). See [Tests](#tests). |
| `docs/learn/` | Concepts behind tcap, from the kernel up, for an operator with no kernel background. |
| `docs/issues/` | Numbered design/backlog notes, each with a `Status: Done/Open` line. See [Design rationale and open follow-ups](#design-rationale-and-open-follow-ups). |
| `docs/reference/` | The exhaustive operator reference (flags, sinks, stats line, security model, internals, image/build settings) that used to live entirely in the README. |

## Architecture rule: who may import the decode dependencies

Only `cmd/tcap-decode` (and `internal/grpcdecode`, which it uses) may
import `grpcurl`, `jhump/protoreflect`, or `golang/snappy`. `cmd/tcap`
must never import them — the capture binary must not link the decoder's
dependencies. This is enforced by `TestTcapBinaryHasNoDecodeDeps`; if that
test starts failing, you've pulled a decode dependency into the wrong
binary.

## Build

```sh
./build.sh [amd64|arm64]        # default amd64; never pushes
```

There is no Makefile; `build.sh` is the single build entrypoint. It gets
`ecapture` (see [Where ecapture comes from](#where-ecapture-comes-from)),
builds `tcap` and `tcap-decode` on the host with `GO_TOOLCHAIN` from
`deps.env`, writes everything to `dist/<arch>/`, and builds a local image
from `Dockerfile`. Every `docker` call passes `--platform linux/<arch>`.

One `Dockerfile` serves both arches. The build context is `dist/` (not
`dist/<arch>/`), and `ARG TARGETARCH` selects `dist/<arch>/`. `docker
buildx` sets `TARGETARCH` from `--platform`; `build.sh` also passes
`--build-arg TARGETARCH=<arch>`, so a plain `docker build` works the same
way.

`SKIP_DOCKER=1` stops after `dist/<arch>/VERSIONS` is written: no image
build. This is what CI uses — it runs `build.sh` once per arch with
`SKIP_DOCKER=1` and then builds the multi-arch image itself from `dist/`.
The `ecapture -v` step still runs ecapture in a throwaway container, so
the host needs docker (and emulation, for the other arch) even with
`SKIP_DOCKER=1`.

Settings can come from a file named by `BUILD_ENV`: copy
`build.env.example` to `build.env` (gitignored) and put real
`REGISTRY`/proxy values there. **Never commit `build.env`** or real
registry/proxy values into a tracked file. Full settings table:
[docs/reference/build-and-image.md](docs/reference/build-and-image.md).

## Dev loop / what CI runs

Exactly what `.github/workflows/ci.yml` runs on every push and PR to
`main` (no docker, no network beyond the public Go module proxy):

```sh
gofmt -l .              # must print nothing
go vet ./...
go test ./... -count=1
```

Plus a shell-syntax check (`bash -n`/`sh -n` depending on shebang) over
`build.sh`, `ecapture/build-ecapture.sh`, and `test/*.sh`.

Module: `github.com/sumanthkumarc/traffic-capture`. `go.mod` pins `go
1.25.0` / toolchain `go1.25.14` — bumped for a transitive `grpcurl`
dependency chain (`golang.org/x/sync` via `protoreflect` →
`protoparse`/`protocompile`); see `deps.env`'s `GO_TOOLCHAIN` comment.

`test/bench/grpc/` is its own Go module (its own `go.mod`/`go.sum`) —
`go build ./...` from the repo root does not include it.

## Tests

Unit, randomized and adversarial reassembly tests live beside the code as
`*_test.go` and run with `go test ./...` (fixtures in
`internal/adapter/testdata/`). `test/` holds everything else:

- `test/local-e2e.sh` — HTTPS capture count, isolation from another pod
  running the same binary, self limits, memory limit, no leftovers, and
  `image_has_no_gor`. Needs the local image built by `./build.sh` first
  (default `IMAGE=traffic-capture:<yyyymmdd>-v1-arm64-local`) and runs
  inside one `--privileged` Linux container.
- `test/grpc-e2e.sh <mode>` — gRPC capture against a hand-wired
  grpc-go client/server (`test/bench/grpc`). Modes: `grpcs` (gRPC over
  TLS), `h2c` (plain source inbound, plus a SIGTERM-under-load check),
  `h2c-out` (plain source on both ends of one flow), `h2c-sndbuf` (short
  writes via a tiny `SO_SNDBUF`), `h2c-kprobe` (`h2c` with `--plain-hook
  kprobe`), `blocked-readers` (runs `test/blocked-readers.sh`: 200
  threads blocked in `read(2)`, fexit must capture 200/200). Every
  plain-source mode asserts `hooks=$EXPECT_HOOKS` on the stats line
  (default `fexit`). `TCAP_CPU_LIMIT=<cores>` runs a throttled capture.
  Every mode except `grpcs` needs BTF in the container's kernel.
- `test/record-fixtures.sh` — regenerates `internal/adapter/testdata/`
  golden fixtures using stock ecapture v2.12.0; supports `ONLY="h2_large
  h1_start"` to re-record specific fixtures.
- `test/fetch-ecapture-release.sh <arch> <outdir>` — fetches a stock
  ecapture release for fixture recording; needs an authenticated `gh`
  CLI.
- `test/check-auth-header.py` — fails if any fixture contains a
  non-dummy `Authorization` value.
- `test/package-release.sh <tag>` — packages `dist/<arch>/` into release
  tarballs; used by `release.yml`.

## Adding a protocol decoder

1. Create a package under `internal/decoder/<name>` implementing
   `adapter.Decoder` (`Name`, `Sniff`, `WantsRead`, `NewConn`) and
   `adapter.ConnDecoder` (`Feed`, `Resync`, `Flush`, `Stats`); see the doc
   comments in `internal/adapter/decoder.go` and the test-only `echo`
   decoder in `internal/adapter/echo_decoder_test.go`.
2. Its `init()` calls `adapter.RegisterDecoder`. `auto`, `h1` and `h2` are
   reserved names.
3. Add one blank import of the package to `cmd/tcap/main.go`. Nothing
   else changes: `--proto <name>`, auto-detection, `--help` and the stats
   line pick it up.
4. Its records are a new `record.Record` kind (embed `record.Common`;
   `Kind()` returns the kind name). The `jsonl` format encodes any kind as
   the usual envelope plus a `data` object; the `gor` format cannot
   (`sink.ErrUnsupportedRecord`), so such a capture needs `--format jsonl`
   (or `?format=jsonl`). `--proto <name>` with any gor-format output is a
   flag error (exit `2`). Under `--proto auto`, a decoder record reaching
   a gor-format output is dropped, counted in `extLost`, and warned about
   once per kind and format; the capture carries on. Replaying it is up
   to your own tooling: gor replays HTTP only.
5. The decoder owns credential handling: the adapter strips credential
   headers from HTTP only, so the decoder must redact secrets (Redis
   `AUTH`, the Postgres `PasswordMessage`, ...) before emitting a record,
   and never log record contents. Duplicates too, for now: ecapture's
   uprobe can re-fire a write, and the adapter does not yet drop such
   repeats for registered decoders (that needs a Prev-chain check), so a
   decoder over the TLS source must tolerate an exact repeat of the
   previous write or deduplicate it itself.
6. Account for every request it sees the start of in exactly one of
   `Stats().Emitted`, `Partial` (still incomplete at `Flush`) or `Lost`
   (in flight at a `Resync`), and never emit a record that may be
   corrupt.

## Architecture notes for contributors

- `internal/h2` has a `doc.go` explaining why it can't just reuse
  `golang.org/x/net/http2`'s `Framer`/`hpack.Decoder` as-is — read it
  before touching HTTP/2 framing.
- `internal/adapter` is where most reassembly complexity lives; see
  [docs/reference/internals.md](docs/reference/internals.md) for the
  write-chain/reorder-buffer design it implements.
- Platform-specific code in `internal/supervisor` uses `_linux.go`/
  `_other.go` suffixes, not build tags with ambiguous names.

For deep design rationale beyond what's needed to make a change, see
[Design rationale and open follow-ups](#design-rationale-and-open-follow-ups)
below — don't duplicate it here.

## Where ecapture comes from

`build.sh` takes `ecapture` from the first of these that applies:

1. **Prebuilt** (`ECAPTURE_BIN=<file>`): copy that file. Nothing is built
   or downloaded.
2. **Dev mode** (`ECAPTURE_SRC=<dir>`): build the working tree exactly as
   it is on disk, uncommitted changes included. `VERSIONS` records a
   diff hash so the build can be traced to a commit plus an exact diff.
3. **Pinned mode** (`ECAPTURE_BUILD_FROM_SOURCE=1`): clone `deps.env`'s
   `ECAPTURE_REPO` at `ECAPTURE_REF` and refuse to build unless the
   clone's `HEAD` equals `ECAPTURE_SHA`. This compiles the same source
   release mode downloads, but embeds CO-RE bytecode only (`make
   build_core`), while the release binary also embeds non-CO-RE bytecode.
4. **Release mode** (the default): download the fork's release tarball
   and verify its sha256 against `ECAPTURE_RELEASE_SHA256_<AMD64|ARM64>`
   from `deps.env`. A mismatch, or an empty pin, stops the build before
   anything else is built.

Dev and pinned mode compile ecapture in a Linux container with
`ecapture/build-ecapture.sh`, which also runs the fork's
`internal/probe/gotls` and `cli/cmd` tests.

The bundled `ecapture` is upstream ecapture plus six patches, applied in
this order (`deps.env` pins the fork's repo/ref/sha):

| Patch | Change |
|---|---|
| 0001 | `--dst` static destination filter, `--write-only`, variable-size perf events |
| 0002 | `--dst-host` destination filter, re-resolved every `--dst-resolve-interval` |
| 0003 | Event timestamp (`TS:`) in each event's text preamble |
| 0004 | Write boundaries: `Last:` (event ends its hooked write), `Seg:` (chunk index within the write), `Prev:` (timestamp of the connection's previous write) |
| 0005 | Drain the perf readers on probe stop or cancel, instead of discarding what they hold |
| 0006 | The `ecapture tcp` module (the plain source) and the dst filter it shares with gotls |

`tcap` checks for 0003 and 0004 at runtime and exits `1` if events lack
them. Without 0006, `tcap --source plain` exits `1` when ecapture starts.

The fork keeps these patches as one squashed commit on top of upstream
`v2.12.0` (`deps.env`'s `ECAPTURE_SHA`) and publishes it as a GitHub
release named `vX.Y.Z-tcap.N`. A new ecapture feature reaches the image by
bumping `ECAPTURE_RELEASE` and the two `ECAPTURE_RELEASE_SHA256_*` lines
in `deps.env` (its own "How to bump ecapture" comment has the steps),
then a rebuild and the e2e.

### Upgrading to a new upstream ecapture release

1. In the fork, fetch upstream's tags and branch from the new tag:
   `git switch -c gotls/<new-tag> <new-tag>`.
2. Cherry-pick the patch commits from the current branch, in order:
   `git cherry-pick <old-tag>..gotls/<old-tag>`. Conflicts are most
   likely in `kern/gotls_kern.c`, `internal/probe/gotls/` (`event.go`,
   `config.go`, `gotls_probe.go`), `cli/cmd/gotls.go` and
   `internal/probe/base/base_probe.go`.
3. Build in dev mode (`ECAPTURE_SRC=<fork> ./build.sh <arch>`);
   `ecapture/build-ecapture.sh` runs the fork's `internal/probe/gotls`
   and `cli/cmd` tests as part of the build.
4. Run `test/local-e2e.sh` and `test/grpc-e2e.sh grpcs` against the new
   image, and check the accounting identity and `foreignConns=0` on the
   stats line. If upstream changed the event text format, tcap's parser
   (`internal/adapter/event.go`) needs the same change.
5. Squash the patches into one commit, push the branch, and set
   `ECAPTURE_REF` and `ECAPTURE_SHA` in `deps.env` to the release tag you
   will cut and its commit (pinned mode then builds the same commit).
6. Cut a release `vX.Y.Z-tcap.N` on the fork (push only the tag; the
   workflow creates the release), then bump `deps.env`'s release pin and
   checksums.

## Releases

A release is a GitHub release whose tag is `vX.Y.Z` (semver). Publishing
one whose tag starts with `v` runs `.github/workflows/release.yml` (a
draft release does not trigger it — only a published one). The workflow
publishes the image `ghcr.io/<owner>/traffic-capture:<tag>`, multi-arch
(`linux/amd64` and `linux/arm64`, one manifest list), tagged `<tag>` and
`sha-<first 7 chars of the commit>`, plus these assets uploaded to the
release: `traffic-capture-<tag>-linux-{amd64,arm64}.tar.gz` (each holding
`tcap`, `tcap-decode`, `VERSIONS`, `well-known/`, `LICENSE`, `NOTICE`,
`README.md`; see [Release archives](#release-archives) below),
`checksum-<tag>.txt`, and `images-<tag>.txt`.

`:latest` moves only for a release that is not a pre-release (marked so
in the GitHub UI, or a tag with a `-` suffix like `v0.1.0-rc1`). A manual
re-run moves `:latest` only when its `move_latest` input is set, so
re-running an older tag does not move `:latest` back to it. Clearing the
pre-release flag on an existing release does not re-run the workflow
(GitHub fires `released`, not `published`, for that) — start a manual run
with `move_latest=true` instead.

The workflow runs `SKIP_DOCKER=1 ./build.sh <arch>` once per arch
(release mode — downloads the pinned ecapture fork release, builds
nothing from the fork), packages the archives with
`test/package-release.sh <tag>`, and builds the image with `docker
buildx` from `dist/`. It uses only the repository's `GITHUB_TOKEN`.

**To cut a release:**

1. Make sure CI is green on the commit you want to release.
2. In GitHub, go to Releases, then "Draft a new release".
3. Choose a new tag `vX.Y.Z` on `main`, and write the release notes.
4. Optional: mark it as a pre-release, to keep `:latest` where it is.
5. Click "Publish release". The workflow uploads the archives, the
   checksum file and `images-<tag>.txt` to that release, and pushes the
   image.

To re-run the workflow for an existing release (e.g. after a failed
run), start the `release` workflow by hand ("Run workflow") with the
tag; the release must already exist. Assets with the same name are
replaced.

**To verify a release:**

```sh
docker buildx imagetools inspect ghcr.io/<owner>/traffic-capture:<tag>   # lists linux/amd64 and linux/arm64
gh release download <tag> --repo <owner>/traffic-capture
shasum -a 256 -c checksum-<tag>.txt                                     # or sha256sum -c
```

The ghcr package is private when first pushed; the owner makes it public
in the package settings on GitHub. To mirror it to another registry,
use a tool that copies the whole manifest list (`docker pull` only
fetches the local platform), e.g. `docker buildx imagetools create --tag
<internal-image>:<tag> ghcr.io/<owner>/traffic-capture:<tag>`.

### Release archives

`test/package-release.sh <tag>` packages what `build.sh` left in
`dist/`. For each arch directory with a full build, it writes
`dist/traffic-capture-<tag>-linux-<arch>.tar.gz` (one top-level
directory holding `tcap`, `tcap-decode`, `VERSIONS`, `well-known/`,
`LICENSE`, `NOTICE`, `README.md`) and `dist/checksum-<tag>.txt`. The
archives do not hold `ecapture`: that binary is the fork release's own
asset, and the image carries it.

## CI/CD reference

- **`.github/workflows/ci.yml`** — format/vet/test/shell-syntax on every
  push and PR to `main`. No docker, no network beyond the public Go
  module proxy.
- **`.github/workflows/release.yml`** — triggered on a published `v*`
  GitHub release, or manual `workflow_dispatch`. Matrix `amd64`/`arm64`
  build job, then a publish job that pushes the multi-arch image and
  uploads release assets (see [Releases](#releases) above).

There is no PR template, issue template, or `CODEOWNERS` in this repo
today.

## Repo conventions

- No Makefile — `build.sh` is the canonical build entrypoint.
- `build.env` is local-only and gitignored; never commit real
  `REGISTRY`/proxy values or other secrets.
- There is no `CONTRIBUTING.md` separate from this file.

## Design rationale and open follow-ups

`docs/issues/NNNN-*.md` is the established place for design history and
open backlog items, each with a `Status: Done/Open` line. Check there
before re-litigating a design decision, and add a new numbered note there
for open follow-ups or design rationale worth recording — not a GitHub
issue, and not a new section in this file or the README.
