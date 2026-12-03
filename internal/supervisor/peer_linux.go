//go:build linux

package supervisor

// defaultVerifyPeerOwnership is true on Linux, where /proc/net/tcp{,6} and
// /proc/<pid>/fd exist and acceptOwned (see peer.go) can verify which process really
// holds the other end of an accepted connection. verifyPeerOwnership (in peer.go)
// starts at this value but is a plain var, not a const, specifically so tests can
// override it -- passing acceptOwned a fake procfs root as its own parameter -- to
// exercise the real verification logic against a fake procfs tree on any OS, including
// a build where this file (named _linux.go, so Go never compiles it outside
// GOOS=linux) isn't even part of the binary.
const defaultVerifyPeerOwnership = true
