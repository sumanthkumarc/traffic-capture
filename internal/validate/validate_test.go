package validate

import (
	"fmt"
	"strings"
	"testing"
)

func TestReadRecordsRoundTrip(t *testing.T) {
	// Create two framed records
	rec1Header := "1 id1 1000000000 100\n"
	rec1Payload := `{"key":"value"}`
	rec1 := rec1Header + rec1Payload

	rec2Header := "1 id2 2000000000 200\n"
	rec2Payload := `{"foo":"bar"}`
	rec2 := rec2Header + rec2Payload

	// Combine with goreplay separator
	data := rec1 + "\n🐵🙈🙉\n" + rec2 + "\n🐵🙈🙉\n"
	r := strings.NewReader(data)

	records, err := ReadRecords(r)
	if err != nil {
		t.Fatalf("ReadRecords failed: %v", err)
	}

	if len(records) != 2 {
		t.Errorf("expected 2 records, got %d", len(records))
	}

	// Check first record
	if records[0].Type != '1' {
		t.Errorf("record 0 type: expected '1', got %c", records[0].Type)
	}
	if records[0].ID != "id1" {
		t.Errorf("record 0 ID: expected 'id1', got %q", records[0].ID)
	}
	if records[0].TsNs != 1000000000 {
		t.Errorf("record 0 TsNs: expected 1000000000, got %d", records[0].TsNs)
	}
	// Payload should be only the HTTP part (after meta line)
	if string(records[0].Payload) != rec1Payload {
		t.Errorf("record 0 payload mismatch: expected %q, got %q", rec1Payload, string(records[0].Payload))
	}

	// Check second record
	if records[1].Type != '1' {
		t.Errorf("record 1 type: expected '1', got %c", records[1].Type)
	}
	if records[1].ID != "id2" {
		t.Errorf("record 1 ID: expected 'id2', got %q", records[1].ID)
	}
	if records[1].TsNs != 2000000000 {
		t.Errorf("record 1 TsNs: expected 2000000000, got %d", records[1].TsNs)
	}
	// Payload should be only the HTTP part (after meta line)
	if string(records[1].Payload) != rec2Payload {
		t.Errorf("record 1 payload mismatch: expected %q, got %q", rec2Payload, string(records[1].Payload))
	}
}

func TestCheckValid(t *testing.T) {
	// Create a valid _search JSON record
	searchBody := `{"query":"test"}`
	searchHTTP := fmt.Sprintf("GET /api/_search?foo=bar HTTP/1.1\r\nContent-Length: %d\r\n\r\n", len(searchBody))
	searchPayload := searchHTTP + searchBody

	rec1 := Record{
		Type:    '1',
		ID:      "id1",
		TsNs:    1000000000,
		Payload: []byte(searchPayload),
	}

	// Create a valid _msearch NDJSON record
	msearchBody := "{\"index\":\"test\"}\n{\"field\":\"value\"}\n"
	msearchHTTP := fmt.Sprintf("POST /api/_msearch HTTP/1.1\r\nContent-Length: %d\r\n\r\n", len(msearchBody))
	msearchPayload := msearchHTTP + msearchBody

	rec2 := Record{
		Type:    '1',
		ID:      "id2",
		TsNs:    2000000000,
		Payload: []byte(msearchPayload),
	}

	report := Check([]Record{rec1, rec2}, Options{BodyCheck: "json"})

	if !report.OK() {
		t.Errorf("expected OK(), got report: %+v", report)
	}
	if report.Records != 2 {
		t.Errorf("expected Records=2, got %d", report.Records)
	}
}

func TestCheckCLMismatch(t *testing.T) {
	// Content-Length: 10 but body is 9 bytes
	http := "GET /api/search HTTP/1.1\r\nContent-Length: 10\r\n\r\n"
	body := `123456789`
	payload := http + body

	rec := Record{
		Type:    '1',
		ID:      "id1",
		TsNs:    1000000000,
		Payload: []byte(payload),
	}

	report := Check([]Record{rec}, Options{BodyCheck: "json"})

	if report.CLMismatch != 1 {
		t.Errorf("expected CLMismatch=1, got %d", report.CLMismatch)
	}
	if report.OK() {
		t.Errorf("expected OK()=false, got true")
	}
}

func TestCheckMsearchMissingTrailingNewline(t *testing.T) {
	// _msearch without trailing newline - use real newline between lines
	body := "{\"index\":\"test\"}\n{\"field\":\"v\"}" // no trailing \n
	http := fmt.Sprintf("POST /api/_msearch HTTP/1.1\r\nContent-Length: %d\r\n\r\n", len(body))
	payload := http + body

	rec := Record{
		Type:    '1',
		ID:      "id1",
		TsNs:    1000000000,
		Payload: []byte(payload),
	}

	report := Check([]Record{rec}, Options{BodyCheck: "json"})

	if report.BadBody != 1 {
		t.Errorf("expected BadBody=1, got %d", report.BadBody)
	}
	if report.OK() {
		t.Errorf("expected OK()=false, got true")
	}
}

func TestCheckAuthorizationPresent(t *testing.T) {
	// Record with Authorization header
	body := `{}`
	http := fmt.Sprintf("GET /api/search HTTP/1.1\r\nAuthorization: Bearer token\r\nContent-Length: %d\r\n\r\n", len(body))
	payload := http + body

	rec := Record{
		Type:    '1',
		ID:      "id1",
		TsNs:    1000000000,
		Payload: []byte(payload),
	}

	report := Check([]Record{rec}, Options{BodyCheck: "json"})

	if report.HasAuthorization != 1 {
		t.Errorf("expected HasAuthorization=1, got %d", report.HasAuthorization)
	}
	if report.OK() {
		t.Errorf("expected OK()=false, got true")
	}
}

func TestCheckBodyNone(t *testing.T) {
	// With BodyCheck="none", invalid JSON should still pass
	body := `not json !!!`
	http := fmt.Sprintf("GET /api/search HTTP/1.1\r\nContent-Length: %d\r\n\r\n", len(body))
	payload := http + body

	rec := Record{
		Type:    '1',
		ID:      "id1",
		TsNs:    1000000000,
		Payload: []byte(payload),
	}

	report := Check([]Record{rec}, Options{BodyCheck: "none"})

	if !report.OK() {
		t.Errorf("expected OK(), got report: %+v", report)
	}
	if report.Records != 1 {
		t.Errorf("expected Records=1, got %d", report.Records)
	}
}

func TestReadRecordsChainedWithCheck(t *testing.T) {
	// Test that chains ReadRecords → Check on a framed stream
	// Contains a valid _msearch NDJSON record and a plain JSON record

	msearchBody := "{\"index\":\"test\"}\n{\"field\":\"value\"}\n"
	msearchHTTP := fmt.Sprintf("GET /api/_msearch HTTP/1.1\r\nContent-Length: %d\r\n\r\n", len(msearchBody))
	msearchRecord := "1 id1 1000000000 100\n" + msearchHTTP + msearchBody

	searchBody := `{"query":"test"}`
	searchHTTP := fmt.Sprintf("GET /api/_search HTTP/1.1\r\nContent-Length: %d\r\n\r\n", len(searchBody))
	searchRecord := "1 id2 2000000000 200\n" + searchHTTP + searchBody

	data := msearchRecord + "\n🐵🙈🙉\n" + searchRecord + "\n🐵🙈🙉\n"
	r := strings.NewReader(data)

	records, err := ReadRecords(r)
	if err != nil {
		t.Fatalf("ReadRecords failed: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}

	report := Check(records, Options{BodyCheck: "json"})

	if report.Records != 2 {
		t.Errorf("expected Records=2, got %d", report.Records)
	}
	if report.BadBody != 0 {
		t.Errorf("expected BadBody=0, got %d, errors: %v", report.BadBody, report.Errors)
	}
	if report.CLMismatch != 0 {
		t.Errorf("expected CLMismatch=0, got %d", report.CLMismatch)
	}
	if !report.OK() {
		t.Errorf("expected OK(), got report: %+v", report)
	}
}

func TestReadRecordsErrorMissingFields(t *testing.T) {
	// Meta line with fewer than 3 fields
	data := "1 id1\n{\"test\":\"data\"}\n🐵🙈🙉\n"
	r := strings.NewReader(data)

	_, err := ReadRecords(r)
	if err == nil {
		t.Errorf("expected error for meta line with missing fields, got nil")
	}
	if !strings.Contains(err.Error(), "has 2 fields") {
		t.Errorf("expected error mentioning field count, got: %v", err)
	}
}

func TestReadRecordsErrorUnparsableTimestamp(t *testing.T) {
	// Meta line with unparsable timestamp
	data := "1 id1 not_a_number 100\n{\"test\":\"data\"}\n🐵🙈🙉\n"
	r := strings.NewReader(data)

	_, err := ReadRecords(r)
	if err == nil {
		t.Errorf("expected error for unparsable timestamp, got nil")
	}
	if !strings.Contains(err.Error(), "unparsable timestamp") {
		t.Errorf("expected error mentioning timestamp, got: %v", err)
	}
}

func TestReadRecordsErrorTrailingData(t *testing.T) {
	// Stream ends with leftover non-whitespace data
	data := "1 id1 1000000000 100\n{\"test\":\"data\"}\n🐵🙈🙉\nextra data"
	r := strings.NewReader(data)

	_, err := ReadRecords(r)
	if err == nil {
		t.Errorf("expected error for trailing data, got nil")
	}
	if !strings.Contains(err.Error(), "trailing data") {
		t.Errorf("expected error mentioning trailing data, got: %v", err)
	}
}

// A header name padded with whitespace is still detected as Authorization.
func TestCheckAuthorizationPaddedName(t *testing.T) {
	for _, h := range []string{"Authorization : Basic ZHVtbXk6ZHVtbXk=", " authorization: Basic ZHVtbXk6ZHVtbXk=", "AUTHORIZATION\t: Basic ZHVtbXk6ZHVtbXk="} {
		payload := "GET /api/search HTTP/1.1\r\n" + h + "\r\nContent-Length: 2\r\n\r\n{}"
		report := Check([]Record{{Type: '1', ID: "id1", TsNs: 1, Payload: []byte(payload)}}, Options{BodyCheck: "json"})
		if report.HasAuthorization != 1 {
			t.Errorf("%q: expected HasAuthorization=1, got %d", h, report.HasAuthorization)
		}
	}
}

// TestValidateReportsCredentialHeaders: a record carrying any credential header the
// adapter strips by default counts in HasCredentialHeader (and in its HasAuthorization
// alias), once per record, and fails the check.
func TestValidateReportsCredentialHeaders(t *testing.T) {
	for _, h := range []string{
		"x-amz-security-token: dummy-session-token",
		"Proxy-Authorization: Basic ZHVtbXk6ZHVtbXk=",
		"Authorization: Basic ZHVtbXk6ZHVtbXk=",
	} {
		payload := "GET /api/search HTTP/1.1\r\n" + h + "\r\nX-Amz-Date: 20261201T000000Z\r\nContent-Length: 2\r\n\r\n{}"
		name := h[:strings.IndexByte(h, ':')]
		report := Check([]Record{{Type: '1', ID: "id1", TsNs: 1, Payload: []byte(payload)}}, Options{BodyCheck: "json"})
		if report.HasCredentialHeader != 1 || report.HasAuthorization != 1 {
			t.Errorf("%s: HasCredentialHeader=%d HasAuthorization=%d, want 1, 1", name, report.HasCredentialHeader, report.HasAuthorization)
		}
		if report.OK() {
			t.Errorf("%s: OK() = true, want false", name)
		}
	}

	// Several credential headers on one record count once; a record with none, zero.
	payload := "GET / HTTP/1.1\r\nAuthorization: x\r\nX-Amz-Security-Token: y\r\nProxy-Authorization: z\r\n\r\n"
	clean := "GET / HTTP/1.1\r\nX-Amz-Date: 20261201T000000Z\r\n\r\n"
	report := Check([]Record{{Type: '1', Payload: []byte(payload)}, {Type: '1', Payload: []byte(clean)}}, Options{BodyCheck: "json"})
	if report.HasCredentialHeader != 1 || report.HasAuthorization != 1 {
		t.Errorf("HasCredentialHeader=%d HasAuthorization=%d, want 1, 1", report.HasCredentialHeader, report.HasAuthorization)
	}
}
