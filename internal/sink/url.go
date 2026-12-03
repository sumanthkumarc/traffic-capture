package sink

import "strings"

// URLChecker is optionally implemented by a Driver whose URL needs checks beyond its
// parameters: the file driver requires an absolute path and no host, stdout takes
// neither and must be allowed by Options. ParseOutput calls CheckURL once the URL is
// parsed and its parameters validated, so a bad output fails at startup; a driver
// calls it again from Open, for an OutputURL built without ParseOutput. Errors follow
// ParseOutput's rule: name the driver and what is wrong, never echo the URL.
type URLChecker interface {
	CheckURL(u OutputURL, opts Options) error
}

// withBareScheme returns raw in the opaque form "name:" (keeping any "?query") when
// raw is nothing but a registered scheme name, such as "stdout" or "STDOUT?format=x";
// otherwise raw unchanged. A value with no scheme that is not exactly a driver's name
// (a bare path, say) is left for ParseOutput to reject.
func withBareScheme(raw string) string {
	name, query, hasQuery := strings.Cut(raw, "?")
	if name == "" || strings.ContainsAny(name, ":/") {
		return raw
	}
	if _, ok := lookupDriver(name); !ok {
		return raw
	}
	if hasQuery {
		return name + ":?" + query
	}
	return name + ":"
}
