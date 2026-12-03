// Package supervisor implements the tcap CLI: flag parsing, process
// supervision and the capture lifecycle (self-limits, ecapture -- gotls for the TLS
// source, tcp for the plain source -- the in-process adapter, the output sinks, and
// ordered shutdown).
package supervisor

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
	"github.com/sumanthkumarc/traffic-capture/internal/cgroup"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// sourceTLS and sourcePlain are Config.Source's two values. "" (ParseArgs's zero value
// before defaulting) also means sourceTLS, so existing callers that never set Source
// keep the original, ecapture-based behaviour unchanged.
const (
	sourceTLS   = "tls"
	sourcePlain = "plain"
)

// errPlainNeedsTarget is ParseArgs's error for a plain source with neither direction
// selected.
const errPlainNeedsTarget = "--source plain needs --port (inbound) and/or --dst-host/--dst-ip (outbound)"

// Config holds everything needed to run one capture session.
type Config struct {
	DstHost         string
	DstPort         int
	DstIPs          []string
	ResolveInterval time.Duration

	// AllowAuthorities are the --allow-authority names (TLS source only, needs DstHost):
	// extra request Host/:authority names the adapter's authority guard accepts besides
	// DstHost. Each is host only, lowercase, no port; duplicates and DstHost itself are
	// dropped.
	AllowAuthorities []string

	TargetPID      int
	Elf            string
	CPULimit       float64
	MemLimit       int64
	AllowUnlimited bool

	// AllowStdoutOutput permits a stdout output, which would send captured request data
	// into the container's logs.
	AllowStdoutOutput bool

	// Outputs are where records go (--output, at least one), each parsed and validated
	// by sink.ParseOutput with SinkOptions. Format is the encoder for an output without
	// ?format= (--format, default "gor"); JSONLBody is the jsonl format's body rendering
	// (--jsonl-body, default "auto").
	Outputs   []sink.OutputURL
	Format    string
	JSONLBody string

	// StripHeaders is the effective list of header names the adapter strips from every
	// request: adapter.DefaultStripHeaders plus each --strip-header, lowercased and
	// deduplicated (adapter.MergeStripHeaders). The adapter merges the defaults in
	// again itself, so a Config built without ParseArgs still strips them.
	StripHeaders []string

	// Protocols is adapter.Config.Protocols (--proto, default "auto"): one of auto, h1,
	// h2 or a registered decoder's name, already checked by adapter.Config.Validate.
	Protocols []string

	IdleWarn      time.Duration
	Duration      time.Duration
	StatsInterval time.Duration
	AcceptTimeout time.Duration // default 60s; not a flag

	// Source selects the capture source, both run by the patched ecapture: sourceTLS
	// (the default) is `ecapture gotls`, which hooks the target binary's Go TLS writes;
	// sourcePlain is `ecapture tcp`, which hooks the kernel's tcp_sendmsg/tcp_recvmsg
	// for the target's cgroup (outbound by DstHost/DstIPs, inbound by PlainPort, or
	// both; Linux >= 5.5 with BTF, checked by Run's preflight). Either way the events go
	// through the adapter (which auto-detects HTTP/1.1 vs HTTP/2 and always strips the
	// credential headers) to the sinks. There used to be a plain-source protocol ("http1": a
	// single gor process decoding HTTP/1.1 itself, no adapter) but it bypassed the
	// adapter, so Authorization headers were emitted unstripped, which tcap must never
	// do.
	Source string

	// Direction is the adapter's adapter.Config.Direction: "write" for TLS and for
	// outbound plain capture (DstHost/DstIPs), "read" for inbound plain capture
	// (PlainPort), "requests" for both (ecapture tcp --direction both: the inbound and
	// the outbound request streams, both parsed as requests). "" means derive it from
	// those fields (plainDirection). With ecapture tcp input, a registered decoder
	// (--proto) sees only reads on connections it owns, and the module's UUID carries a
	// send|recv direction token (tcp:<pid>_<send|recv>_<tuple>), so one socket's reads
	// and writes arrive under two connection keys: adapter.DirectionBoth (not reachable
	// from the CLI) delivers no reads to decoders today (docs/issues/0002, "Follow-ups").
	Direction string

	// PlainPort is the target app's own listening port: the plain source's inbound
	// capture (ecapture tcp --direction recv --local-port). Only meaningful for
	// sourcePlain.
	PlainPort int

	// PlainHook is ecapture tcp's hook route (--plain-hook, passed as --hook): "auto"
	// (ParseArgs's default: fexit where the kernel supports it, else kprobe with a
	// warning), "kprobe" or "fexit". "" passes no --hook (ecapture's default, auto).
	// Only meaningful for sourcePlain.
	PlainHook string

	EcapturePort int

	EcaptureBin string
	CgroupFS    string
	ProcFS      string
	SysFS       string // default /sys: the eBPF plain engine's BTF preflight reads <SysFS>/kernel/btf/vmlinux

	// PeerProcFS is the procfs root that the ecapture listener's peer-ownership check
	// (acceptOwned, peer.go) reads on Linux: <PeerProcFS>/net/tcp{,6} and
	// <PeerProcFS>/<child pid>/fd. ParseArgs sets it to /proc, the same as ProcFS; ""
	// means ProcFS (peerProcFS). It is separate from ProcFS only so a test can keep the
	// cgroup and memory checks on a fake tree while the peer check reads the real
	// kernel data for the real child process it started.
	PeerProcFS string
}

// peerProcFS is c.PeerProcFS, or c.ProcFS when it is unset.
func (c Config) peerProcFS() string {
	if c.PeerProcFS != "" {
		return c.PeerProcFS
	}
	return c.ProcFS
}

// plainDirection is the adapter direction of a plain capture: inbound
// (--port) reads, outbound (--dst-host/--dst-ip) writes, or, with both, "requests":
// the server's reads on --port and the client's writes to the destinations are two
// request streams on different connections, and both are parsed as requests.
func plainDirection(port int, hasDst bool) string {
	switch {
	case port != 0 && hasDst:
		return adapter.DirectionRequests
	case port != 0:
		return adapter.DirectionRead
	}
	return adapter.DirectionWrite
}

// direction is c.Direction, or, when unset, what ParseArgs would have derived: the
// TLS source captures writes; the plain source per plainDirection.
func (c Config) direction() string {
	if c.Direction != "" {
		return c.Direction
	}
	if c.Source == sourcePlain {
		return plainDirection(c.PlainPort, c.DstHost != "" || len(c.DstIPs) > 0)
	}
	return adapter.DirectionWrite
}

// SinkOptions are the supervisor-level defaults every output is parsed and opened with.
func (c Config) SinkOptions() sink.Options {
	return sink.Options{Format: c.Format, JSONLBody: c.JSONLBody, AllowStdout: c.AllowStdoutOutput}
}

// plainHookValues are --plain-hook's accepted values (ecapture tcp --hook).
var plainHookValues = []string{"auto", "kprobe", "fexit"}

// Accepted values of --jsonl-body. --format accepts any registered encoder
// (sink.EncoderNames), the same set as ?format=.
var jsonlBodyValues = []string{"auto", "utf8", "base64"}

// readmeSinksPointer ends the --help text, after the generated sink help.
const readmeSinksPointer = `See "Output sinks" in README.md for an example per sink and the jsonl format.`

// acceptTimeoutDefault is Config.AcceptTimeout's default. There is no flag for it;
// tests that need a shorter timeout set Config.AcceptTimeout directly.
const acceptTimeoutDefault = 60 * time.Second

// stringSliceFlag implements flag.Value for a repeatable string flag (--dst-ip,
// --output, --strip-header, --allow-authority).
type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// ErrHelp is matched (errors.Is) by the error ParseArgs returns for --help/-h; that
// error is a *HelpError carrying the usage text to print.
var ErrHelp = errors.New("help requested")

// HelpError is ParseArgs's result for --help/-h: not a config error, so the caller
// prints Usage to stdout and exits 0.
type HelpError struct {
	Usage string
}

func (e *HelpError) Error() string        { return ErrHelp.Error() }
func (e *HelpError) Is(target error) bool { return target == ErrHelp }

// usageHeader precedes the flag defaults in tcap's --help output.
const usageHeader = `Usage:
  tcap [flags] --output <url> [--output <url>...]
  tcap validate [--bodies json|none] <file>...

Every --output is a sink URL (see "Output sinks" below); records are written to all of
them. See README.md for the flag reference, the stats line and exit codes.

Flags:
`

// ParseArgs parses tcap's flags. It returns a config error (never a usage error
// written anywhere) so the caller can decide how to report it; the caller maps any
// error here to exit code 2, except a *HelpError (errors.Is(err, ErrHelp)) for
// --help/-h.
func ParseArgs(args []string) (Config, error) {
	// gor's output flags used to follow a "--"; a leftover one would otherwise end flag
	// parsing silently and leave the rest unread.
	for _, a := range args {
		if a == "--" {
			return Config{}, errors.New("-- is no longer accepted; gor output flags were replaced by --output <url> (see --help)")
		}
	}

	fs := flag.NewFlagSet("tcap", flag.ContinueOnError)
	// The flag package writes its own error and usage text on a parse error; it goes
	// to a buffer, not to stderr, because the caller reports the returned error itself.
	// The buffer is used only for --help.
	var flagOut bytes.Buffer
	fs.SetOutput(&flagOut)
	fs.Usage = func() {}

	var dstHost string
	var dstIPs, outputs, stripHeaders, allowAuthorities stringSliceFlag
	var elf string
	resolveInterval := fs.Duration("resolve-interval", 60*time.Second, "re-resolve --dst-host every interval")
	targetPID := fs.Int("target-pid", 1, "target app PID in the shared PID namespace")
	fs.StringVar(&elf, "elf", "", "target ELF path (default <procfs>/<target-pid>/exe)")
	cpuLimit := fs.Float64("cpu-limit", 0.5, "self CPU limit in cores")
	memLimit := fs.String("mem-limit", "512Mi", "self memory limit")
	idleWarn := fs.Duration("idle-warn", 60*time.Second, "warn if no requests are captured for this long")
	duration := fs.Duration("duration", 0, "stop after this long (0 = until signalled)")
	ecapturePort := fs.Int("ecapture-port", 9900, "local port ecapture streams events to")
	statsInterval := fs.Duration("stats-interval", 10*time.Second, "stats line interval")
	allowUnlimited := fs.Bool("allow-unlimited", false, "continue past failed safety checks (not for prod)")
	allowStdoutOutput := fs.Bool("allow-stdout-output", false, "permit a stdout output (captured data goes to container logs)")
	fs.Var(&outputs, "output", "output sink URL, e.g. file:///out/cap.gor (repeatable; at least one)")
	formatValues := sink.EncoderNames()
	format := fs.String("format", "gor", "record format of outputs without ?format=: "+strings.Join(formatValues, " or "))
	jsonlBody := fs.String("jsonl-body", "auto", "jsonl format body rendering: "+strings.Join(jsonlBodyValues, ", "))
	fs.StringVar(&dstHost, "dst-host", "", "destination host (host, host:port, or URL; port defaults to 443); with --source plain: outbound capture of the target's requests to it, host:port required")
	fs.Var(&dstIPs, "dst-ip", "static destination ip:port (repeatable); with --source plain: outbound, like --dst-host")
	fs.Var(&allowAuthorities, "allow-authority", "also accept this request Host/:authority on the TLS source, for front doors where the connect host differs from :authority (repeatable; adds to --dst-host)")
	fs.Var(&stripHeaders, "strip-header", "also strip this request header, e.g. x-api-key (repeatable; adds to "+strings.Join(adapter.DefaultStripHeaders, ", ")+")")
	source := fs.String("source", sourceTLS, "capture source: tls (ecapture gotls) or plain (plaintext TCP via ecapture tcp: kernel tcp_sendmsg/tcp_recvmsg hooks in the target's cgroup; needs Linux >= 5.5 with BTF)")
	plainPort := fs.Int("port", 0, "plain source: inbound capture of the target app's requests on its own listening port. "+
		"--source plain needs --port and/or --dst-host/--dst-ip; with both, one ecapture tcp --direction both captures the inbound requests (received on --port) and the outbound requests (sent to the destinations), and no responses; tcap parses both as requests (direction=requests)")
	plainHook := fs.String("plain-hook", "auto", "plain source: ecapture tcp hook route: auto (fexit where the kernel supports it, else kprobe with a warning), kprobe (kprobe/kretprobe; the host-wide kretprobe return-slot pool can drop reads silently) or fexit (fentry/fexit on BPF trampolines, or fail); the stats line's hooks= shows the route in use")
	proto := fs.String("proto", adapter.ProtoAuto, "wire protocol: auto (detect per connection), h1, h2 or a registered decoder (see Protocols below)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flagOut.Reset()
			flagOut.WriteString(usageHeader)
			fs.PrintDefaults()
			flagOut.WriteString("\n")
			flagOut.WriteString(sink.HelpText(sink.Options{Format: *format}))
			flagOut.WriteString("\n" + readmeSinksPointer + "\n")
			flagOut.WriteString("\n" + adapter.DecoderHelpText())
			return Config{}, &HelpError{Usage: flagOut.String()}
		}
		return Config{}, err
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected argument %q (outputs are given with --output <url>)", fs.Arg(0))
	}

	switch *source {
	case sourceTLS, sourcePlain:
	default:
		return Config{}, fmt.Errorf("--source must be %q or %q, got %q", sourceTLS, sourcePlain, *source)
	}

	// Validate everything that could otherwise panic deep inside Run (e.g.
	// time.NewTicker on a non-positive duration) rather than fail cleanly here.
	if math.IsNaN(*cpuLimit) || math.IsInf(*cpuLimit, 0) {
		return Config{}, fmt.Errorf("--cpu-limit must be a finite number in (0, 64], got %v", *cpuLimit)
	}
	if *cpuLimit <= 0 || *cpuLimit > 64 {
		return Config{}, fmt.Errorf("--cpu-limit must be in (0, 64], got %v", *cpuLimit)
	}
	if *targetPID < 1 {
		return Config{}, fmt.Errorf("--target-pid must be >= 1, got %d", *targetPID)
	}
	if *ecapturePort < 1 || *ecapturePort > 65535 {
		return Config{}, fmt.Errorf("--ecapture-port must be in 1..65535, got %d", *ecapturePort)
	}
	if *statsInterval <= 0 {
		return Config{}, fmt.Errorf("--stats-interval must be positive, got %s", *statsInterval)
	}
	if *idleWarn < 0 {
		return Config{}, fmt.Errorf("--idle-warn must be >= 0 (0 disables it), got %s", *idleWarn)
	}

	hasDst := dstHost != "" || len(dstIPs) > 0
	if *source == sourcePlain {
		if elf != "" {
			return Config{}, fmt.Errorf("--elf is TLS-source only: ecapture tcp hooks the kernel, not a binary")
		}
		if *plainPort < 0 || *plainPort > 65535 {
			return Config{}, fmt.Errorf("--port must be in 1..65535, got %d", *plainPort)
		}
		if *plainPort == 0 && !hasDst {
			return Config{}, errors.New(errPlainNeedsTarget)
		}
		if !slices.Contains(plainHookValues, *plainHook) {
			return Config{}, fmt.Errorf("--plain-hook must be auto, kprobe or fexit, got %q", *plainHook)
		}
	} else {
		if *plainPort != 0 {
			return Config{}, fmt.Errorf("--port is plain-source only")
		}
		plainHookSet := false
		fs.Visit(func(f *flag.Flag) { plainHookSet = plainHookSet || f.Name == "plain-hook" })
		if plainHookSet {
			return Config{}, fmt.Errorf("--plain-hook is plain-source only")
		}
		if !hasDst {
			return Config{}, fmt.Errorf("--dst-host or at least one --dst-ip is required")
		}
	}

	var cfg Config
	if dstHost != "" {
		host, port, explicit, err := normalizeDstHost(dstHost)
		if err != nil {
			return Config{}, fmt.Errorf("--dst-host: %w", err)
		}
		// 443 is the TLS default only: with no port the plain source's kernel filter
		// would match port 443 and capture nothing.
		if *source == sourcePlain && !explicit {
			return Config{}, fmt.Errorf("--dst-host %q with --source plain needs a port: plaintext services have no default port; use host:port", dstHost)
		}
		cfg.DstHost = host
		cfg.DstPort = port
	}

	if len(allowAuthorities) > 0 {
		if *source == sourcePlain {
			return Config{}, errors.New("--allow-authority applies to the TLS source only (the plain source filters the destination in the kernel)")
		}
		if dstHost == "" {
			return Config{}, errors.New("--allow-authority needs --dst-host: the authority guard is off with --dst-ip alone")
		}
		for _, v := range allowAuthorities {
			host, _, _, err := normalizeDstHost(v)
			if err == nil && host == "" {
				err = errors.New("empty host")
			}
			if err != nil {
				return Config{}, fmt.Errorf("--allow-authority %q: %w", v, err)
			}
			if host != cfg.DstHost && !slices.Contains(cfg.AllowAuthorities, host) {
				cfg.AllowAuthorities = append(cfg.AllowAuthorities, host)
			}
		}
	}

	for _, ip := range dstIPs {
		if err := validateDstIP(ip); err != nil {
			return Config{}, fmt.Errorf("--dst-ip %q: %w", ip, err)
		}
	}
	cfg.DstIPs = dstIPs
	if dstHost == "" {
		cfg.DstPort = commonPort(dstIPs)
	}

	if !slices.Contains(formatValues, *format) {
		return Config{}, fmt.Errorf("--format must be one of %s, got %q", strings.Join(formatValues, ", "), *format)
	}
	if !slices.Contains(jsonlBodyValues, *jsonlBody) {
		return Config{}, fmt.Errorf("--jsonl-body must be one of %s, got %q", strings.Join(jsonlBodyValues, ", "), *jsonlBody)
	}
	for _, name := range stripHeaders {
		if !isHTTPToken(name) {
			return Config{}, fmt.Errorf("invalid --strip-header %q", name)
		}
	}
	cfg.StripHeaders = adapter.MergeStripHeaders(stripHeaders)

	cfg.Protocols = []string{*proto}
	if err := (adapter.Config{Protocols: cfg.Protocols}).Validate(); err != nil {
		return Config{}, fmt.Errorf("--proto: %w", err)
	}

	cfg.Format = *format
	cfg.JSONLBody = *jsonlBody
	cfg.AllowStdoutOutput = *allowStdoutOutput
	if len(outputs) == 0 {
		return Config{}, errors.New(`at least one --output is required (see "Output sinks" in --help)`)
	}
	for _, raw := range outputs {
		u, err := sink.ParseOutput(raw, cfg.SinkOptions())
		if err != nil {
			return Config{}, err // the registry's own text: names the sink, never a secret
		}
		cfg.Outputs = append(cfg.Outputs, u)
	}
	// A pinned registered decoder emits only non-HTTP records, which the gor format
	// cannot represent: every record would be dropped (adapter: counted lost, warned).
	switch *proto {
	case adapter.ProtoAuto, adapter.ProtoH1, adapter.ProtoH2:
	default:
		for _, u := range cfg.Outputs {
			if u.Format == "gor" {
				return Config{}, fmt.Errorf("--proto %s records cannot be written in the gor format; use --format jsonl or ?format=jsonl on every --output", *proto)
			}
		}
	}

	cfg.CPULimit = *cpuLimit

	mem, err := cgroup.ParseMem(*memLimit)
	if err != nil {
		return Config{}, fmt.Errorf("--mem-limit: %w", err)
	}
	cfg.MemLimit = mem

	cfg.ResolveInterval = *resolveInterval
	cfg.TargetPID = *targetPID
	cfg.IdleWarn = *idleWarn
	cfg.Duration = *duration
	cfg.EcapturePort = *ecapturePort
	cfg.StatsInterval = *statsInterval
	cfg.AllowUnlimited = *allowUnlimited
	cfg.AcceptTimeout = acceptTimeoutDefault
	cfg.Source = *source
	cfg.PlainPort = *plainPort
	cfg.Direction = adapter.DirectionWrite
	if *source == sourcePlain {
		cfg.Direction = plainDirection(*plainPort, hasDst)
		cfg.PlainHook = *plainHook
	}

	cfg.ProcFS = "/proc"
	cfg.PeerProcFS = "/proc"
	cfg.CgroupFS = "/sys/fs/cgroup"
	cfg.SysFS = "/sys"

	cfg.Elf = elf
	if cfg.Elf == "" {
		cfg.Elf = filepath.Join(cfg.ProcFS, strconv.Itoa(cfg.TargetPID), "exe")
	}

	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	cfg.EcaptureBin = filepath.Join(exeDir, "ecapture")

	return cfg, nil
}

// normalizeDstHost strips a URL scheme and path, defaults the port to 443 (explicit
// reports whether s had one), and lowercases the host (DNS names are
// case-insensitive).
func normalizeDstHost(s string) (host string, port int, explicit bool, err error) {
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "", 0, false, fmt.Errorf("empty host")
	}

	h, p, splitErr := net.SplitHostPort(s)
	explicit = splitErr == nil
	if !explicit {
		h, p = s, "443"
	}
	portNum, err := strconv.Atoi(p)
	if err != nil {
		return "", 0, false, fmt.Errorf("invalid port %q: %w", p, err)
	}
	return strings.ToLower(h), portNum, explicit, nil
}

// isHTTPToken reports whether s is a valid HTTP field name: a non-empty RFC 9110
// token, every byte a tchar.
func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// validateDstIP requires ip:port with a numeric IP.
func validateDstIP(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return err
	}
	if net.ParseIP(host) == nil {
		return fmt.Errorf("not an IP: %q", host)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("invalid port %q: %w", port, err)
	}
	return nil
}

// commonPort returns the port every ip:port in ips shares, or 0 if they differ (or
// there are none).
func commonPort(ips []string) int {
	port := -1
	for _, ip := range ips {
		_, p, err := net.SplitHostPort(ip)
		if err != nil {
			return 0
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0
		}
		if port == -1 {
			port = n
		} else if port != n {
			return 0
		}
	}
	if port == -1 {
		return 0
	}
	return port
}

// ecaptureDirections maps adapter.Config.Direction to ecapture tcp's --direction.
var ecaptureDirections = map[string]string{
	adapter.DirectionWrite: "send",
	adapter.DirectionRead:  "recv",
	adapter.DirectionBoth:  "both",
	// Inbound (recv on --local-port) plus outbound (send to --dst): request streams only.
	adapter.DirectionRequests: "both",
}

// EcaptureCommandArgs builds the patched ecapture's argument list: the gotls module
// for the TLS source, the tcp module for the plain source. Both share
// the cgroup filter, the destination filter and the output; gotls always passes the
// resolve interval, tcp only with --dst-host (it re-resolves nothing else).
//
//	gotls --elfpath E --text-source hook --perf-reorder --write-only --cgroup_path D
//	      [--dst-host h:p] --dst-resolve-interval I [--dst ip:port]... --output tcp://...
//	tcp --perf-reorder --cgroup_path D --direction send|recv|both [--hook auto|kprobe|fexit]
//	    [--dst-host h:p --dst-resolve-interval I] [--dst ip:port]... [--local-port N] --output tcp://...
func EcaptureCommandArgs(c Config, targetCgroupDir string) []string {
	plain := c.Source == sourcePlain
	var args []string
	if plain {
		args = []string{"tcp", "--perf-reorder"}
	} else {
		args = []string{
			"gotls",
			"--elfpath", c.Elf,
			"--text-source", "hook",
			"--perf-reorder",
			"--write-only",
		}
	}
	args = append(args, "--cgroup_path", targetCgroupDir)
	if plain {
		args = append(args, "--direction", ecaptureDirections[c.direction()])
		if c.PlainHook != "" {
			args = append(args, "--hook", c.PlainHook)
		}
	}
	if c.DstHost != "" {
		args = append(args, "--dst-host", fmt.Sprintf("%s:%d", c.DstHost, c.DstPort))
	}
	if !plain || c.DstHost != "" {
		args = append(args, "--dst-resolve-interval", c.ResolveInterval.String())
	}
	for _, ip := range c.DstIPs {
		args = append(args, "--dst", ip)
	}
	if plain && c.PlainPort != 0 {
		args = append(args, "--local-port", strconv.Itoa(c.PlainPort))
	}
	args = append(args, "--output", fmt.Sprintf("tcp://127.0.0.1:%d", c.EcapturePort))
	return args
}
