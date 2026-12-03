# HTTP/1.1: one captured request emitted more than once

Status: Open. Found on 2026-12-03 while re-recording the `h1_start` adapter fixture.
Because of it, the `h1_start` fixture in the tree is still the older recording (see the
comment above its line in `test/record-fixtures.sh`). Related: README "dupFrames" and
"resyncDrops"; the HTTP/1.1 re-fire check in `internal/adapter/chunk.go`.

## Symptom

Fresh HTTP/1.1 recordings make the adapter emit more requests than the bench client
sent. Every recording below was made with `test/record-fixtures.sh` on the local arm64
VM (kernel 7.2), with stock ecapture v2.12.0 (`gotls --text-source hook --perf-reorder`).
Stats come from the default fixture Config (`DstPort: 9443, DstHost: "bench.local"`).
All the Stats figures below were re-measured on 2026-12-03 from the preserved candidate
recordings. Two kinds of failure appear:

- **Over-count.** Two recordings of
  `record_start h1_start h1 -rate 20 -duration 10s -auth -http1 -body-kb 1` (client
  reported `n=200 errs=0`) gave `Requests = Emitted = AuthRedacted = 208` and `203`.
  Both had `Events` equal to `Requests`, `DupFrames 0`, `ResyncDrops 0` and
  `validate.Check` `BadBody 0`. Every path and host was one the client sends. A
  recording with the client's default varying bodies (2 KB to 48 KB) gave `Emitted 201`
  (`Events 426, DupFrames 4, ResyncDrops 9`; the same DupFrames and ResyncDrops as the
  older fixture, by coincidence). In that recording, every emitted body was byte-equal
  to a body the client sent.
- **Mis-assembled body.** Another default-body recording gave `Emitted 200` but
  `BadBody 2` (`Events 424, DupFrames 7, ResyncDrops 15`). Both bad records are the
  client's 48 KB body: 49144 bytes, with the right length. In both, bytes 36637 to 49144
  are a copy of the same body's bytes from offset 3869 onward. The request has the right
  Content-Length but the wrong content.

HTTP/2 recordings made in the same sessions, with the same ecapture and VM, emitted
exactly the 200 requests sent.

## What is known

- HTTP/1.1 has no frame or stream ids. A write that ecapture reports twice is the known
  uprobe re-fire, which `dupFrames` catches on HTTP/2 (README "dupFrames"). On HTTP/1.1,
  a re-fired write can look exactly like a second, identical request.
- The HTTP/1.1 re-fire check in `chunk.go` drops a chunk only when it equals the
  previous chunk *while a request is still being assembled* (`len(c.buf) > 0`). Once a
  request completes and the buffer drains, the check clears `lastH1Chunk`.
  - **Inference, not verified:** with 1 KB bodies, each request is one write and one
    event. So a re-fire of a whole request arrives after the original has completed,
    passes the check, and is parsed as a new request. That fits `Events == Requests`
    with `DupFrames 0`.
- The older `h1_start` recording already shows `DupFrames 4, ResyncDrops 9`. So
  re-fires and resyncs were happening then too. That recording just happened to come out
  at exactly 200.
- The fixtures come from stock ecapture, so their events carry no `TS`/`Seg`/`Last`/`Prev`
  preamble fields. The bundled ecapture adds those fields for live runs. The fixture
  tests' `seq` variant (`withWriteSeq`) gives exactly the same Stats as the raw variant
  for all four candidates (re-measured). But it builds the chain from the event order,
  so it cannot show what a real re-fire's `Prev` looks like.

## What to check first

1. In the over-count candidates, byte-equality alone cannot find the extra events.
   Byte-equal neighbours (consecutive write chunks on the same connection with equal
   data) are far more common than the excess, because every 1 KB body is identical and
   one path in three repeats. A data-only comparison counts 79 and 84 such pairs, and
   the review counted 30 and 28, against an excess of 8 and 3. Use the timestamp gap
   between neighbours (and, with the bundled ecapture, `Prev`/`Last`) to tell a re-fire
   from a genuine repeat. Then check whether the re-fires found that way account for the
   excess.
2. With the bundled ecapture (TS/Seg/Last/Prev present), check whether a re-fire can be
   identified: same bytes, `Prev` equal to the original write's `TS`, and the original
   already `Last`. Also check whether the HTTP/2 re-fire handling in `align.go`/`order.go`
   can be applied to HTTP/1.1 chunks without dropping genuine identical requests.
3. For the 48 KB case, check whether the copied range goes through the 16 KiB-chunk
   reassembly path (`ecaptureMaxChunk`). A write larger than 16 KiB arrives as several
   events that share one TS. A re-fired or reordered chunk spliced into the body at the
   wrong place would explain the copied byte range.

## How to reproduce

`ONLY="h1_start" test/record-fixtures.sh`, with the h1 line as in the script
(`-rate 20 -duration 10s -auth -http1 -body-kb 1`; drop `-body-kb 1` for the
varying-body case). Then run the adapter over the new `h1_start.jsonl.gz` with the fixture
Config, and compare `Stats().Emitted` with `meta.json`'s `sent`. The failure is
intermittent: the four recent recordings failed three times on over-count and once on
`BadBody`. The failing candidates are kept outside the public repo. Ask the owner for them.

## Impact

On the TLS source over HTTP/1.1, replay would send duplicate requests, and they are
non-idempotent POSTs in the bench. In the mis-assembled case it would send a request
whose body is wrong but whose length looks valid. Scenario A, per the internal sweep
notes, ran over HTTP/2 (not re-checked here), so its counts would be unaffected. The
plain source's HTTP/1.1 path shares the adapter's
HTTP/1.1 decoder, so it may be affected too. That has not been tested.

**Suggested fix.** Not decided. First find which event the extra request comes from
(step 1 above). Then decide whether `Prev`/`Last` can identify an HTTP/1.1 re-fire well
enough to drop it, rather than widening the byte-equality check. A wider byte-equality
check would also drop genuine identical requests.
