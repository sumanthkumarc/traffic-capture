# `TestWaitOrKillKillsProcessGroup` fails in a container without an init process

Status: Open. Found on 2026-12-03 while running the supervisor tests inside a plain
`docker run golang:1.25 go test ./internal/supervisor/` on Linux. Related: `waitOrKill`
in `internal/supervisor/proc.go`, the test in `internal/supervisor/proc_test.go`.

## Symptom

The test starts a child that starts a grandchild, calls `waitOrKill`, and then asserts
the grandchild is gone with `kill(pid, 0)`. In a container whose PID 1 is the `go`
command (no init), the killed grandchild is never reaped: nothing adopts and waits for
orphans, so it stays a zombie, `kill(pid, 0)` still succeeds, and the test reports
"grandchild still alive". Run alone it failed every time; in a full package run the
result depends on timing. With `docker run --init …` it passed 5 of 5 runs, and the full
`-race` package run passed 94 of 94. GitHub-hosted runners have a real init, so the CI
workflow is not affected; a `container:` job or a local Docker run without `--init` is.

## Suggested fix

Either of:
1. In the test, treat a zombie as dead: read `/proc/<pid>/stat` and accept state `Z`
   (Linux only; keep `kill(pid, 0)` as the check elsewhere).
2. Document `--init` for container runs of the test suite (README "Tests") and leave the
   test as it is.

Option 1 is preferred: the test should not depend on who reaps orphans.
