//go:build !linux

package supervisor

// defaultVerifyPeerOwnership is false on non-Linux builds: there is no /proc/net/tcp
// to read, so acceptOwned (see peer.go) falls back to accepting the first connection
// with a one-time warning instead. Only ever compiled in for local/test runs -- the
// production debug image is Linux -- mirroring the same split sysproc_other.go makes
// for SysProcAttr.
const defaultVerifyPeerOwnership = false
