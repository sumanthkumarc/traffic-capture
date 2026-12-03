package sink

import (
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
)

// formatParam is the query parameter every driver accepts, naming the encoder.
const formatParam = "format"

// defaultFormatName is the encoder used when neither ?format= nor Options.Format is set.
const defaultFormatName = "gor"

var (
	regMu    sync.RWMutex
	drivers  = map[string]Driver{}
	encoders = map[string]Encoder{}
)

// RegisterDriver makes d available under its scheme (case-insensitive). Drivers call
// it from init. It panics on an empty or duplicate scheme, or on a malformed ParamSpec
// list (an empty or repeated name, or the reserved name "format").
func RegisterDriver(d Driver) {
	scheme := strings.ToLower(d.Scheme())
	if !validScheme(scheme) {
		panic(fmt.Sprintf("sink: RegisterDriver: invalid scheme %q", d.Scheme()))
	}
	seen := map[string]bool{}
	for _, p := range d.Params() {
		switch {
		case p.Name == "":
			panic(fmt.Sprintf("sink: RegisterDriver %s: parameter with no name", scheme))
		case p.Name == formatParam:
			panic(fmt.Sprintf("sink: RegisterDriver %s: parameter name %q is reserved", scheme, formatParam))
		case seen[p.Name]:
			panic(fmt.Sprintf("sink: RegisterDriver %s: parameter %s declared twice", scheme, p.Name))
		}
		seen[p.Name] = true
	}
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := drivers[scheme]; dup {
		panic(fmt.Sprintf("sink: RegisterDriver: scheme %q registered twice", scheme))
	}
	drivers[scheme] = d
}

// RegisterEncoder makes e available as ?format=<e.Name()>. Encoders call it from init.
// It panics on an empty or duplicate name.
func RegisterEncoder(e Encoder) {
	name := e.Name()
	if name == "" {
		panic("sink: RegisterEncoder: empty name")
	}
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := encoders[name]; dup {
		panic(fmt.Sprintf("sink: RegisterEncoder: format %q registered twice", name))
	}
	encoders[name] = e
}

// Drivers returns every registered driver, sorted by scheme.
func Drivers() []Driver {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Driver, 0, len(drivers))
	for _, d := range drivers {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Scheme()) < strings.ToLower(out[j].Scheme())
	})
	return out
}

func lookupDriver(scheme string) (Driver, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	d, ok := drivers[strings.ToLower(scheme)]
	return d, ok
}

// EncoderNames returns every registered encoder's name (the values ?format= accepts),
// sorted.
func EncoderNames() []string { return sortedKeys(encoders) }

func lookupEncoder(name string) (Encoder, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	e, ok := encoders[name]
	return e, ok
}

func sortedKeys[V any](m map[string]V) []string {
	regMu.RLock()
	defer regMu.RUnlock()
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func defaultFormat(opts Options) string {
	if opts.Format != "" {
		return opts.Format
	}
	return defaultFormatName
}

func unknownSchemeError(scheme string) error {
	return fmt.Errorf("sink: unknown output scheme %q (known: %s)", scheme, strings.Join(sortedKeys(drivers), ", "))
}

func unknownFormatError(scheme, format string) error {
	return fmt.Errorf("sink %s: unknown format %q (known: %s)", scheme, format, strings.Join(sortedKeys(encoders), ", "))
}

// validScheme reports whether s is a URL scheme (RFC 3986: a letter, then letters,
// digits, '+', '-' or '.'), already lower-cased.
func validScheme(s string) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// ParseOutput parses and validates one output URL:
//
//	scheme://[host[,host...]][/path][?param=value&...]   or   scheme:path[?...]
//
// The scheme (case-insensitive) selects the driver; ?format= (else Options.Format,
// else "gor") must name a registered encoder; every other parameter must be one the
// driver declares, given at most once, never an Env parameter, and must satisfy its
// Enum and Validate. Env parameters are read from the environment. An empty value
// counts as not given. Required parameters are checked last. Userinfo
// (user:password@host) is rejected, so Raw never carries a credential. Errors name the
// driver and the parameter, never a parameter's value. A value that is only a
// driver's name ("stdout") means "name:"; any other value without a scheme, such as a
// bare file path, is an error. A driver implementing URLChecker checks the result last.
func ParseOutput(raw string, opts Options) (OutputURL, error) {
	s := withBareScheme(raw)
	i := strings.IndexByte(s, ':')
	if i <= 0 {
		return OutputURL{}, fmt.Errorf("sink: output has no scheme (want scheme://...)")
	}
	scheme := strings.ToLower(s[:i])
	if !validScheme(scheme) {
		return OutputURL{}, fmt.Errorf("sink: output has an invalid scheme %q", s[:i])
	}
	d, ok := lookupDriver(scheme)
	if !ok {
		return OutputURL{}, unknownSchemeError(scheme)
	}

	rest, query, _ := strings.Cut(s[i+1:], "?")
	var hosts []string
	if after, ok := strings.CutPrefix(rest, "//"); ok {
		authority := after
		rest = ""
		if j := strings.IndexByte(after, '/'); j >= 0 {
			authority, rest = after[:j], after[j:]
		}
		for _, h := range strings.Split(authority, ",") {
			if strings.Contains(h, "@") {
				// userinfo: a credential that would then be printed with the output
				return OutputURL{}, fmt.Errorf("sink %s: credentials in the URL are not accepted; use the driver's environment parameters", scheme)
			}
			if h != "" {
				hosts = append(hosts, h)
			}
		}
	}
	path, err := url.PathUnescape(rest)
	if err != nil {
		return OutputURL{}, fmt.Errorf("sink %s: bad path escape", scheme)
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return OutputURL{}, fmt.Errorf("sink %s: bad query string", scheme)
	}

	specs := d.Params()
	specOf := func(name string) (ParamSpec, bool) {
		k := slices.IndexFunc(specs, func(p ParamSpec) bool { return p.Name == name })
		if k < 0 {
			return ParamSpec{}, false
		}
		return specs[k], true
	}

	names := make([]string, 0, len(q))
	for name := range q {
		names = append(names, name)
	}
	sort.Strings(names)
	params := map[string]string{}
	format := defaultFormat(opts)
	for _, name := range names {
		vals := q[name]
		spec, known := specOf(name)
		switch {
		case name != formatParam && !known:
			return OutputURL{}, fmt.Errorf("sink %s: unknown parameter %s", scheme, name)
		case len(vals) > 1:
			return OutputURL{}, fmt.Errorf("sink %s: parameter %s given more than once", scheme, name)
		case spec.Env != "":
			return OutputURL{}, fmt.Errorf("sink %s: %s must come from %s", scheme, name, spec.Env)
		case vals[0] == "":
			// an empty value is the same as not giving the parameter
		case name == formatParam:
			format = vals[0]
		default:
			params[name] = vals[0]
		}
	}
	if _, ok := lookupEncoder(format); !ok {
		return OutputURL{}, unknownFormatError(scheme, format)
	}

	for _, spec := range specs {
		if spec.Env != "" {
			if v := os.Getenv(spec.Env); v != "" {
				params[spec.Name] = v
			}
		}
		v, given := params[spec.Name]
		if !given {
			if spec.Required {
				if spec.Env != "" {
					return OutputURL{}, fmt.Errorf("sink %s requires %s (set %s)", scheme, spec.Name, spec.Env)
				}
				return OutputURL{}, fmt.Errorf("sink %s requires %s", scheme, spec.Name)
			}
			continue
		}
		if len(spec.Enum) > 0 && !slices.Contains(spec.Enum, v) {
			if spec.Env != "" {
				return OutputURL{}, fmt.Errorf("sink %s: %s must be one of %s", scheme, spec.Name, strings.Join(spec.Enum, ", "))
			}
			return OutputURL{}, fmt.Errorf("sink %s: %s must be one of %s (got %s)", scheme, spec.Name, strings.Join(spec.Enum, ", "), v)
		}
		if spec.Validate != nil {
			if err := spec.Validate(v); err != nil {
				return OutputURL{}, fmt.Errorf("sink %s: %s: %v", scheme, spec.Name, err)
			}
		}
	}

	u := OutputURL{
		Raw:    raw,
		Scheme: scheme,
		Path:   path,
		Hosts:  hosts,
		Format: format,
		Params: params,
	}
	if c, ok := d.(URLChecker); ok {
		if err := c.CheckURL(u, opts); err != nil {
			return OutputURL{}, err
		}
	}
	return u, nil
}

// HelpText describes every registered driver and its parameters, and the formats,
// for --help. The format line's "(default ...)" is opts.Format, the default the caller
// resolved (the supervisor's --format), else the built-in gor:
//
//	Output sinks:
//	  memory://...
//	      tag      (required) label recorded with every write
//	      ...
func HelpText(opts Options) string {
	var b strings.Builder
	b.WriteString("Output sinks:\n")
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	for _, d := range Drivers() {
		usage := strings.ToLower(d.Scheme()) + "://..."
		if u, ok := d.(Usager); ok && u.Usage() != "" {
			usage = u.Usage()
		}
		fmt.Fprintf(tw, "  %s\n", usage)
		for _, p := range d.Params() {
			var notes []string
			if p.Required {
				notes = append(notes, "(required)")
			}
			if p.Help != "" {
				notes = append(notes, p.Help)
			}
			if len(p.Enum) > 0 {
				notes = append(notes, "(one of: "+strings.Join(p.Enum, ", ")+")")
			}
			if p.Env != "" {
				notes = append(notes, "(from env "+p.Env+" only)")
			}
			fmt.Fprintf(tw, "      %s\t%s\n", p.Name, strings.Join(notes, " "))
		}
	}
	tw.Flush()
	fmt.Fprintf(&b, "  Every sink takes %s=<name>, one of: %s (default %s).\n",
		formatParam, strings.Join(sortedKeys(encoders), ", "), defaultFormat(opts))
	return b.String()
}
