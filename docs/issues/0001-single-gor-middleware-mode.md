# Plain source: evaluate a single gor process with tcap as `--middleware`

Status: Done — superseded by native sinks (A5). gor B was removed in A5: tcap writes its
outputs itself (internal/sink). gor A went in B8: the plain source now runs on
`ecapture tcp` (see `0002-plaintext-socket-probe.md`), and B9 removed the gor binary
from the image. No gor process is left in the capture path for a middleware to replace.
What follows is kept as history.

## Problem

The plain source (`--source plain`) runs two gor processes: gor A captures with
`--input-raw :<port> --input-raw-protocol binary --output-tcp`, tcap's plain reader and
adapter reassemble and render the requests, and gor B (`--input-tcp`) carries the user's
outputs. gor alone cannot parse h2c/gRPC or strip `Authorization`, and a gor pipeline
runs inside one process, so tcap sits between two of them.

Several pieces exist only because of the second process:

- the relay listener for gor A: `PlainRelayPort`, the loopback listener and its peer
  check (`acceptOwned`, counted in `foreignConns`) in `internal/supervisor/run.go`;
- the `--output-tcp-workers 1` constraint on gor A in `internal/supervisor/config.go`
  (gor's `TCPOutput` round-robins across every worker, while tcap keeps only the first
  connection);
- the GOMEMLIMIT split in `internal/supervisor/run.go` (`gorAEnv`/`gorBEnv`): the 40%
  single-gor share is halved, 20% each;
- the shutdown order in `session.shutdown` (`internal/supervisor/run.go`): stop gor A,
  drain the plain reader to EOF, then stop gor B.

## Proposal

Run one gor with tcap as its middleware:

```
gor --input-raw :<port> --input-raw-protocol binary --middleware "tcap middleware" <outputs>
```

gor's `--middleware` hook (`middleware.go`, wired in `Emitter.Start` in `emitter.go`)
writes every input message to the child's stdin, hex-encoded, one line per message, and
reads the child's stdout the same way. The child may drop, hold, or emit any number of
lines, asynchronously, and there is no line-size cap on either side.

- The parent `tcap` keeps the cgroup limits, the stats line and the target checks, and
  supervises gor.
- The middleware child (`tcap middleware`) runs the plain reader and the adapter on
  stdin/stdout.

## Known costs (from the gor fork's code)

- **Hex encoding** doubles the bytes in both directions (stdin and stdout).
- **Topology inversion.** gor spawns the middleware, so the parent `tcap` supervises gor,
  and gor supervises the `tcap middleware` child. The child's counters (`emitted`,
  `lost`, `plainReorder`, ...) have to be reported back to the parent for the stats
  line, for example over a side channel or a stats file.
- **No drain on shutdown.** `Middleware.Close()` cancels the child's
  `exec.CommandContext`, which SIGKILLs it without closing its stdin or reading its
  stdout to EOF, so records the child has not yet written are lost. This needs a gor fix
  that is worth sending upstream: close the child's stdin, wait for stdout EOF with a
  timeout, then kill.
- **Command parsing.** gor splits the `--middleware` string on single spaces, with no
  quoting, so no argument to `tcap middleware` can contain a space.
- **TLS source unchanged.** The TLS source still needs gor's `--input-tcp`, so the
  token file and the peer-verify code stay either way.
- **Where the 5 MiB cut lands.** With a middleware, gor's `--copy-buffer-size` cut in
  `CopyMulty` applies to what the middleware writes back (tcap's rendered records), not
  to the raw capture: the raw messages reach the middleware uncut. The plain reader's
  record cap (5 MiB + 4 KiB) and the "group larger than 5 MiB" hole described under
  "Loss on the plain source" in the README would need to be re-derived, and a rendered
  request over 5 MiB would be cut on its way to the outputs.

## Acceptance

- h2c end-to-end: 200/200 requests captured and decoded, and a run stopped with SIGTERM
  loses no record already captured.
- CPU at the 0.5-core `--cpu-limit` compared against the two-gor path at the same request
  rate.
- The plain path's existing guarantees re-verified: `Authorization` always stripped, the
  target-pid/cgroup identity checks, and `foreignConns` dropped from the plain stats line
  (no relay listener remains).
