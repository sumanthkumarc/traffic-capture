package validate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// Record represents a parsed goreplay record
type Record struct {
	Type    byte
	ID      string
	TsNs    int64
	Payload []byte
}

// Options controls validation behavior
type Options struct {
	BodyCheck string // "json" (default) or "none"
}

// CredentialHeaders are the header names (lowercase) the adapter always strips:
// record.CredentialHeaders, which adapter.DefaultStripHeaders also refers to. A record
// carrying any of them counts in Report.HasCredentialHeader.
var CredentialHeaders = record.CredentialHeaders

// Report contains validation results
type Report struct {
	Records    int
	NotRequest int
	CLMismatch int
	BadBody    int
	// HasCredentialHeader counts records carrying at least one CredentialHeaders
	// header (any case).
	HasCredentialHeader int
	// HasAuthorization is a deprecated alias of HasCredentialHeader (same value), kept
	// for one release for scripts that read it; it is no longer authorization-only.
	HasAuthorization int
	Errors           []string
}

// OK returns true if validation passed (Records > 0 and all counters are 0)
func (r Report) OK() bool {
	return r.Records > 0 &&
		r.NotRequest == 0 &&
		r.CLMismatch == 0 &&
		r.BadBody == 0 &&
		r.HasCredentialHeader == 0 &&
		len(r.Errors) == 0
}

// ReadRecords reads goreplay framed records from an io.Reader
func ReadRecords(r io.Reader) ([]Record, error) {
	var records []Record
	reader := bufio.NewReader(r)
	separator := []byte("🐵🙈🙉\n")

	var buffer bytes.Buffer
	recordIdx := 0

	for {
		line, err := reader.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}

		// Check if this line is the separator
		if bytes.Equal(separator, line) {
			// We have a complete record
			fullPayload := buffer.Bytes()
			if len(fullPayload) > 0 {
				// Remove trailing newline before separator (like input_file.go does)
				if fullPayload[len(fullPayload)-1] == '\n' {
					fullPayload = fullPayload[:len(fullPayload)-1]
				}

				// Parse the meta line (first line)
				endOfMetaLine := bytes.IndexByte(fullPayload, '\n')
				if endOfMetaLine == -1 {
					buffer = bytes.Buffer{}
					if err == io.EOF {
						break
					}
					continue
				}

				metaLine := string(fullPayload[:endOfMetaLine])
				parts := strings.Fields(metaLine)

				if len(parts) < 3 {
					return nil, fmt.Errorf("record %d: meta line has %d fields, need at least 3", recordIdx, len(parts))
				}

				ts, err := strconv.ParseInt(parts[2], 10, 64)
				if err != nil {
					return nil, fmt.Errorf("record %d: unparsable timestamp %q: %w", recordIdx, parts[2], err)
				}

				// Payload is only the HTTP request (after meta line)
				httpPayload := fullPayload[endOfMetaLine+1:]

				rec := Record{
					Type:    metaLine[0],
					ID:      parts[1],
					TsNs:    ts,
					Payload: httpPayload,
				}
				records = append(records, rec)
				recordIdx++
			}
			buffer = bytes.Buffer{}
		} else {
			buffer.Write(line)
		}

		if err == io.EOF {
			// Check for leftover data
			if buffer.Len() > 0 {
				leftover := buffer.String()
				if strings.TrimSpace(leftover) != "" {
					return nil, fmt.Errorf("trailing data without record separator: %q", leftover[:min(len(leftover), 50)])
				}
			}
			break
		}
	}

	return records, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Check validates records and returns a report
func Check(recs []Record, opt Options) Report {
	report := Report{}

	for _, rec := range recs {
		report.Records++

		// Rule 1: Type must be '1'
		if rec.Type != '1' {
			report.NotRequest++
			report.addError(fmt.Sprintf("invalid type: %c", rec.Type))
			continue
		}

		// Parse the HTTP request and body
		payload := rec.Payload

		// Find the end of headers (\r\n\r\n)
		headerEndIdx := bytes.Index(payload, []byte("\r\n\r\n"))
		if headerEndIdx == -1 {
			report.BadBody++
			report.addError("malformed record: no end of headers")
			continue
		}

		headerBytes := payload[:headerEndIdx]
		body := payload[headerEndIdx+4:]

		// Split headers on \r\n
		headerLines := bytes.Split(headerBytes, []byte("\r\n"))
		if len(headerLines) < 1 {
			report.BadBody++
			report.addError("malformed record: no headers")
			continue
		}

		requestLine := string(headerLines[0])

		// Rule 4: Check for credential headers (CredentialHeaders, case-insensitive)
		hasCred := false
		contentLengthStr := ""

		for _, header := range headerLines[1:] { // Skip request line
			if len(header) == 0 {
				continue
			}
			colonIdx := bytes.IndexByte(header, ':')
			if colonIdx == -1 {
				continue
			}
			// Trim around the name too: "Authorization : x" is still an Authorization header.
			headerName := bytes.ToLower(bytes.TrimSpace(header[:colonIdx]))
			if record.IsCredentialHeader(string(headerName)) {
				hasCred = true
			}
			if bytes.Equal(headerName, []byte("content-length")) {
				contentLengthStr = strings.TrimSpace(string(header[colonIdx+1:]))
			}
		}

		if hasCred {
			report.HasCredentialHeader++
			report.HasAuthorization++ // the deprecated alias
		}

		// Rule 2: Content-Length must equal body length
		// Missing header with empty body is OK
		if contentLengthStr != "" {
			contentLength, err := strconv.Atoi(contentLengthStr)
			if err != nil || contentLength != len(body) {
				report.CLMismatch++
			}
		} else if len(body) > 0 {
			// Missing Content-Length with non-empty body
			report.CLMismatch++
		}

		// Rule 3: Body must be JSON or NDJSON
		if opt.BodyCheck != "none" {
			// Extract the path from request line (before ?)
			parts := strings.Fields(requestLine)
			if len(parts) >= 2 {
				path := parts[1]
				pathBeforeQuery := strings.Split(path, "?")[0]

				if strings.Contains(pathBeforeQuery, "/_msearch") || strings.Contains(pathBeforeQuery, "/_bulk") {
					// NDJSON validation
					if len(body) > 0 {
						if !bytes.HasSuffix(body, []byte("\n")) {
							report.BadBody++
							report.addError("NDJSON must end with newline")
							continue
						}

						lines := bytes.Split(body, []byte("\n"))
						for _, line := range lines {
							if len(line) == 0 {
								continue // skip empty lines
							}
							if !isValidJSON(line) {
								report.BadBody++
								report.addError("invalid JSON in NDJSON")
								break
							}
						}
					}
				} else {
					// Regular JSON validation
					if len(body) > 0 && !isValidJSON(body) {
						report.BadBody++
						report.addError("body is not valid JSON")
					}
				}
			}
		}
	}

	return report
}

func isValidJSON(data []byte) bool {
	var v interface{}
	return json.Unmarshal(data, &v) == nil
}

func (r *Report) addError(msg string) {
	if len(r.Errors) < 10 {
		r.Errors = append(r.Errors, msg)
	}
}
