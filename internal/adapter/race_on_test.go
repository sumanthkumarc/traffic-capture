//go:build race

package adapter

// raceEnabled: the race detector slows the exhaustive permutation test ~12x, so it
// runs fewer body seeds under -race (the full set runs in a normal `go test`).
const raceEnabled = true
