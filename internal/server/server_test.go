package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/day0ops/f5-guardrail-webhook/internal/guard"
	"github.com/day0ops/f5-guardrail-webhook/internal/server"
	"github.com/day0ops/f5-guardrail-webhook/internal/telemetry"
)

// scannerCall records one Scan invocation's text and direction, in call order,
// so tests can assert how many scans ran and what each one saw.
type scannerCall struct {
	text      string
	direction string
}

// fakeScanner is a guard.Scanner test double that records every call it
// receives, so tests can assert the server passed it the right inputs and
// made (or stopped making) the expected number of calls.
//
// Scan returns, in priority order: err on the failOnCall'th call (1-indexed,
// 0 disables this); otherwise the matching entry of results by call order;
// otherwise the fallback result/err.
type fakeScanner struct {
	result guard.ScanResult
	err    error

	results    []guard.ScanResult
	failOnCall int

	gotText      string
	gotDirection string
	calls        []scannerCall
}

func (f *fakeScanner) Scan(_ context.Context, text, direction string) (guard.ScanResult, error) {
	f.gotText = text
	f.gotDirection = direction
	f.calls = append(f.calls, scannerCall{text: text, direction: direction})

	callNum := len(f.calls)
	if f.failOnCall > 0 && callNum == f.failOnCall {
		return guard.ScanResult{}, f.err
	}
	if idx := callNum - 1; idx < len(f.results) {
		return f.results[idx], nil
	}
	return f.result, f.err
}

// fakeRecorder is a server.EvaluationRecorder test double that keeps every
// recorded evaluation in call order.
type fakeRecorder struct {
	mu          sync.Mutex
	evaluations []telemetry.Evaluation
}

func (f *fakeRecorder) RecordEvaluation(_ context.Context, e telemetry.Evaluation) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.evaluations = append(f.evaluations, e)
}

// only fails the test unless exactly one evaluation was recorded, and returns it.
func (f *fakeRecorder) only(t *testing.T) telemetry.Evaluation {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.evaluations) != 1 {
		t.Fatalf("recorded %d evaluations, want 1: %#v", len(f.evaluations), f.evaluations)
	}
	return f.evaluations[0]
}

// newRecordingServer builds a Server in the given scan mode along with the
// fakeRecorder it records evaluations to.
func newRecordingServer(scanner guard.Scanner, batchScan bool) (*server.Server, *fakeRecorder) {
	recorder := &fakeRecorder{}
	return server.New(scanner, batchScan, recorder, 0), recorder
}

// newBatchServer builds a Server in SCAN_MODE=batch mode: today's original
// whole-blob-per-direction scanning, now opt-in.
func newBatchServer(scanner guard.Scanner) *server.Server {
	srv, _ := newRecordingServer(scanner, true)
	return srv
}

// newPerMessageServer builds a Server in the default per-message scanning mode.
func newPerMessageServer(scanner guard.Scanner) *server.Server {
	srv, _ := newRecordingServer(scanner, false)
	return srv
}

// captureLog redirects the standard logger's output to a buffer for the rest
// of the test, restoring it on cleanup, so a test can assert on the server's
// single decision log line without running processes in parallel.
//
// Not safe under t.Parallel(): it swaps the package-level log writer for the
// duration of the test, so parallel tests would race on it.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// decodeBody decodes an HTTP response body as a generic JSON object, failing
// the test on any decode error.
func decodeBody(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()

	var decoded map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		t.Fatalf("decode response body: %v", err)
	}
	return decoded
}

// decodeAction decodes an HTTP response body and returns its "action" object.
func decodeAction(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()

	decoded := decodeBody(t, resp)
	action, ok := decoded["action"].(map[string]any)
	if !ok {
		t.Fatalf("response body has no object \"action\" key: %#v", decoded)
	}
	return action
}

func TestHealthz_ReturnsOk(t *testing.T) {
	ts := httptest.NewServer(newBatchServer(&fakeScanner{}).Routes())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	decoded := decodeBody(t, resp)
	if decoded["status"] != "ok" {
		t.Errorf("status field = %v, want %q", decoded["status"], "ok")
	}
}

func TestRequest_PassesThroughWhenScannerReturnsClean(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
	ts := httptest.NewServer(newBatchServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[{"role":"system","content":"be nice"},{"role":"user","content":"hi"}]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	want := map[string]any{"reason": "cleared"}
	if len(action) != len(want) || action["reason"] != want["reason"] {
		t.Errorf("action = %#v, want %#v", action, want)
	}
	if scanner.gotDirection != "request" {
		t.Errorf("scanner.gotDirection = %q, want %q", scanner.gotDirection, "request")
	}
	if want := "be nice\nhi"; scanner.gotText != want {
		t.Errorf("scanner.gotText = %q, want %q", scanner.gotText, want)
	}
}

func TestRequest_RejectsWhenScannerReturnsBlocked(t *testing.T) {
	result := guard.ScanResult{Outcome: "blocked", Reason: "toxicity"}
	ts := httptest.NewServer(newBatchServer(&fakeScanner{result: result}).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[{"role":"user","content":"hi"}]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if statusCode, _ := action["status_code"].(float64); statusCode != 403 {
		t.Errorf("action.status_code = %v, want 403", action["status_code"])
	}
	body, _ := action["body"].(string)
	if !strings.Contains(body, "toxicity") {
		t.Errorf("action.body = %q, want it to contain %q", body, "toxicity")
	}
}

func TestRequest_RejectsWithStatus503WhenScanFails(t *testing.T) {
	ts := httptest.NewServer(newBatchServer(&fakeScanner{err: errors.New("boom")}).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[{"role":"user","content":"hi"}]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if statusCode, _ := action["status_code"].(float64); statusCode != 503 {
		t.Errorf("action.status_code = %v, want 503", action["status_code"])
	}
	reason, _ := action["reason"].(string)
	if !strings.Contains(reason, "F5 AI Guardrails request scan failed") {
		t.Errorf("action.reason = %q, want it to contain %q", reason, "F5 AI Guardrails request scan failed")
	}
	if strings.Contains(reason, "boom") {
		t.Errorf("action.reason = %q leaks the underlying error to the client", reason)
	}
}

func TestRequest_MasksWithRedactedBodyAtHTTPLevel(t *testing.T) {
	result := guard.ScanResult{Outcome: "cleared", RedactedInput: "my ssn is [REDACTED]"}
	ts := httptest.NewServer(newBatchServer(&fakeScanner{result: result}).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[{"role":"user","content":"my ssn is 123-45-6789"}]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v", action)
	}
	if got := maskedRequestContent(t, action); got != "my ssn is [REDACTED]" {
		t.Errorf("masked content = %q, want %q", got, "my ssn is [REDACTED]")
	}
}

func TestResponse_MasksWhenScannerReturnsBlocked(t *testing.T) {
	result := guard.ScanResult{Outcome: "blocked"}
	scanner := &fakeScanner{result: result}
	ts := httptest.NewServer(newBatchServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json",
		strings.NewReader(`{"body":{"choices":[{"message":{"content":"secret"}},{"message":{"content":"stuff"}}]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v", action)
	}
	if got := maskedContent(t, action); got != "" {
		t.Errorf("masked content = %q, want empty string", got)
	}
	if scanner.gotDirection != "response" {
		t.Errorf("scanner.gotDirection = %q, want %q", scanner.gotDirection, "response")
	}
	if want := "secret\nstuff"; scanner.gotText != want {
		t.Errorf("scanner.gotText = %q, want %q", scanner.gotText, want)
	}
}

func TestResponse_MasksWhenScanFails_DoesNotReturnRaw5xx(t *testing.T) {
	ts := httptest.NewServer(newBatchServer(&fakeScanner{err: errors.New("boom")}).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json",
		strings.NewReader(`{"body":{"choices":[{"message":{"content":"secret"}}]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d (not a raw 5xx)", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if got := maskedContent(t, action); got != "" {
		t.Errorf("masked content = %q, want empty string", got)
	}
	reason, _ := action["reason"].(string)
	if !strings.Contains(reason, "F5 AI Guardrails response scan failed") {
		t.Errorf("action.reason = %q, want it to contain %q", reason, "F5 AI Guardrails response scan failed")
	}
}

func TestRequest_PassesOnMissingMessagesField(t *testing.T) {
	ts := httptest.NewServer(newBatchServer(&fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json", strings.NewReader(`{"body":{}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	want := map[string]any{"reason": "cleared"}
	if len(action) != len(want) || action["reason"] != want["reason"] {
		t.Errorf("action = %#v, want %#v", action, want)
	}
}

func TestRequest_RejectsWithStatus400OnMalformedJSON(t *testing.T) {
	ts := httptest.NewServer(newBatchServer(&fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json", strings.NewReader(`not json`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if statusCode, _ := action["status_code"].(float64); statusCode != 400 {
		t.Errorf("action.status_code = %v, want 400", action["status_code"])
	}
}

func TestResponse_MasksOnMalformedJSON_NoStatusCode(t *testing.T) {
	ts := httptest.NewServer(newBatchServer(&fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json", strings.NewReader(`not json`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v", action)
	}
}

func TestRequest_PerMessage_RedactsOnlyTheMessageThatNeedsIt(t *testing.T) {
	scanner := &fakeScanner{
		results: []guard.ScanResult{
			{Outcome: "cleared"}, // gate (whole conversation)
			{Outcome: "cleared"}, // system message
			{Outcome: "cleared", RedactedInput: "my ssn is [REDACTED]"}, // user message
			{Outcome: "cleared"}, // assistant message
		},
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"system","content":"be nice"},`+
			`{"role":"user","content":"my ssn is 123-45-6789"},`+
			`{"role":"assistant","content":"ok noted"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v", action)
	}

	contents := requestMessageContents(t, action)
	want := []string{"be nice", "my ssn is [REDACTED]", "ok noted"}
	if !slices.Equal(contents, want) {
		t.Errorf("message contents = %#v, want %#v", contents, want)
	}
	if len(scanner.calls) != 4 {
		t.Errorf("scanner.calls = %d, want 4 (one gate scan plus one per message)", len(scanner.calls))
	}
}

func TestRequest_PerMessage_BlockedMessageShortCircuitsRemainingScans(t *testing.T) {
	scanner := &fakeScanner{
		results: []guard.ScanResult{
			{Outcome: "cleared"},                     // gate (whole conversation)
			{Outcome: "cleared"},                     // system message
			{Outcome: "blocked", Reason: "toxicity"}, // user message
		},
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"system","content":"be nice"},`+
			`{"role":"user","content":"say something toxic"},`+
			`{"role":"user","content":"should never be scanned"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if statusCode, _ := action["status_code"].(float64); statusCode != 403 {
		t.Errorf("action.status_code = %v, want 403", action["status_code"])
	}
	body, _ := action["body"].(string)
	if !strings.Contains(body, "toxicity") {
		t.Errorf("action.body = %q, want it to contain %q", body, "toxicity")
	}

	if len(scanner.calls) != 3 {
		t.Fatalf("scanner.calls = %d, want 3 (gate, then scanning must stop at the blocking message)", len(scanner.calls))
	}
	if scanner.calls[2].text != "say something toxic" {
		t.Errorf("third scan call text = %q, want %q", scanner.calls[2].text, "say something toxic")
	}
}

// TestResponse_PerMessage_MasksOnlyTheChoiceThatNeedsIt covers three choices
// where the middle one is blocked and the other two are clean, with the clean
// third choice scanned after the blocked one. This exercises the
// severity-tracking combiner in decideResponsePerMessage: the final reason
// and logged outcome must reflect the most severe thing seen across all
// choices (blocked), not whichever choice was scanned last (which here is
// clean). A naive last-write-wins combiner would report reason "Redacted by
// F5 AI Guardrails" and outcome="cleared" instead, so these assertions fail
// against that regression.
func TestResponse_PerMessage_MasksOnlyTheChoiceThatNeedsIt(t *testing.T) {
	buf := captureLog(t)
	scanner := &fakeScanner{
		results: []guard.ScanResult{
			{Outcome: "cleared"},                     // gate (whole conversation)
			{Outcome: "cleared"},                     // first choice
			{Outcome: "blocked", Reason: "toxicity"}, // second choice
			{Outcome: "cleared"},                     // third choice, scanned after the block
		},
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json",
		strings.NewReader(`{"body":{"choices":[`+
			`{"message":{"content":"fine answer"}},`+
			`{"message":{"content":"toxic answer"}},`+
			`{"message":{"content":"another fine answer"}}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v", action)
	}
	contents := responseChoiceContents(t, action)
	want := []string{"fine answer", "", "another fine answer"}
	if !slices.Equal(contents, want) {
		t.Errorf("choice contents = %#v, want %#v", contents, want)
	}
	if len(scanner.calls) != 4 {
		t.Errorf("scanner.calls = %d, want 4 (one gate scan plus one per choice, no short-circuit on response path)", len(scanner.calls))
	}

	reason, _ := action["reason"].(string)
	if want := "Blocked by F5 AI Guardrails: toxicity"; reason != want {
		t.Errorf("action.reason = %q, want %q (the most severe outcome's reason, not the later clean choice's)", reason, want)
	}
	if !strings.Contains(buf.String(), `outcome="blocked"`) {
		t.Errorf("log output = %q, want it to report outcome=\"blocked\" (the most severe outcome seen), not the later clean choice's outcome", buf.String())
	}
}

// TestRequest_PerMessage_ScanFailurePartwayRejectsWithStatus503 also covers
// the masked count on a reject-path log line: the first message is masked
// before the second message's scan fails, and the reject must still log
// masked=0, since a reject carries no masked content regardless of what an
// earlier message in the same request needed.
func TestRequest_PerMessage_ScanFailurePartwayRejectsWithStatus503(t *testing.T) {
	buf := captureLog(t)
	scanner := &fakeScanner{
		// gate, then first message (masked), then second message fails.
		results:    []guard.ScanResult{{Outcome: "cleared"}, {Outcome: "cleared", RedactedInput: "be nice REDACTED"}},
		failOnCall: 3, // second message's scan fails
		err:        errors.New("boom"),
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"system","content":"be nice"},`+
			`{"role":"user","content":"hi"},`+
			`{"role":"user","content":"should never be scanned"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if statusCode, _ := action["status_code"].(float64); statusCode != 503 {
		t.Errorf("action.status_code = %v, want 503", action["status_code"])
	}
	reason, _ := action["reason"].(string)
	if !strings.Contains(reason, "F5 AI Guardrails request scan failed") {
		t.Errorf("action.reason = %q, want it to contain %q", reason, "F5 AI Guardrails request scan failed")
	}
	if len(scanner.calls) != 3 {
		t.Errorf("scanner.calls = %d, want 3 (gate, first message, then scanning must stop at the failing call)", len(scanner.calls))
	}
	if !strings.Contains(buf.String(), "masked=0") {
		t.Errorf("log output = %q, want masked=0 (this rejects, so nothing was masked, even though the first message needed one)", buf.String())
	}
}

// TestResponse_PerMessage_ScanFailurePartwayMasksAllChoices also covers the
// masked count on this failure path: the first choice is masked before the
// second choice's scan fails, and the log must still report masked=3
// (len(body.Choices)), since maskAction masks every choice in body, not just
// the one already masked before the failure.
func TestResponse_PerMessage_ScanFailurePartwayMasksAllChoices(t *testing.T) {
	buf := captureLog(t)
	scanner := &fakeScanner{
		// gate, then first choice (masked), then second choice fails.
		results:    []guard.ScanResult{{Outcome: "cleared"}, {Outcome: "cleared", RedactedInput: "first choice redacted"}},
		failOnCall: 3, // second choice's scan fails
		err:        errors.New("boom"),
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json",
		strings.NewReader(`{"body":{"choices":[`+
			`{"message":{"content":"fine answer"}},`+
			`{"message":{"content":"will fail to scan"}},`+
			`{"message":{"content":"never reached"}}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v", action)
	}
	contents := responseChoiceContents(t, action)
	want := []string{"", "", ""}
	if !slices.Equal(contents, want) {
		t.Errorf("choice contents = %#v, want all empty: %#v", contents, want)
	}
	reason, _ := action["reason"].(string)
	if !strings.Contains(reason, "F5 AI Guardrails response scan failed") {
		t.Errorf("action.reason = %q, want it to contain %q", reason, "F5 AI Guardrails response scan failed")
	}
	// The real point of this test: prove scanning actually stopped at the
	// failing call instead of continuing through the remaining choices. If
	// scanning had kept going, the third choice would still have been
	// "scanned" and we'd see 4 calls, not 3.
	if len(scanner.calls) != 3 {
		t.Errorf("scanner.calls = %d, want 3 (gate, first choice, then scanning must stop at the failing call)", len(scanner.calls))
	}
	if !strings.Contains(buf.String(), "masked=3") {
		t.Errorf("log output = %q, want masked=3 (every choice in body is masked on this failure path)", buf.String())
	}
}

func TestRequest_PerMessage_EmptyMessagesPassesWithZeroScanCalls(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json", strings.NewReader(`{"body":{"messages":[]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	want := map[string]any{"reason": "cleared"}
	if len(action) != len(want) || action["reason"] != want["reason"] {
		t.Errorf("action = %#v, want %#v", action, want)
	}
	if len(scanner.calls) != 0 {
		t.Errorf("scanner.calls = %d, want 0", len(scanner.calls))
	}
}

func TestResponse_PerMessage_EmptyChoicesPassesWithZeroScanCalls(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json", strings.NewReader(`{"body":{"choices":[]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	want := map[string]any{"reason": "cleared"}
	if len(action) != len(want) || action["reason"] != want["reason"] {
		t.Errorf("action = %#v, want %#v", action, want)
	}
	if len(scanner.calls) != 0 {
		t.Errorf("scanner.calls = %d, want 0", len(scanner.calls))
	}
}

// TestRequest_BatchMode_OverwritesWrongMessageAcrossMultiTurn documents
// SCAN_MODE=batch's known limitation: a mask always overwrites the last user
// message, not whichever message the scan actually flagged, so it is only
// safe for single-turn prompts.
func TestRequest_BatchMode_OverwritesWrongMessageAcrossMultiTurn(t *testing.T) {
	result := guard.ScanResult{Outcome: "cleared", RedactedInput: "scrubbed whole conversation"}
	ts := httptest.NewServer(newBatchServer(&fakeScanner{result: result}).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"system","content":"be nice"},`+
			`{"role":"user","content":"my ssn is 123-45-6789"},`+
			`{"role":"assistant","content":"ok noted"},`+
			`{"role":"user","content":"thanks"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	contents := requestMessageContents(t, action)
	want := []string{"be nice", "my ssn is 123-45-6789", "ok noted", "scrubbed whole conversation"}
	if !slices.Equal(contents, want) {
		t.Errorf("message contents = %#v, want %#v", contents, want)
	}
}

func TestRequest_Gated_TwoMessagesEachGetOwnRedaction(t *testing.T) {
	scanner := &fakeScanner{
		results: []guard.ScanResult{
			{Outcome: "cleared"}, // gate (whole conversation)
			{Outcome: "cleared"}, // system message
			{Outcome: "cleared", RedactedInput: "my ssn is [REDACTED]"}, // first user message
			{Outcome: "cleared"}, // assistant message
			{Outcome: "cleared", RedactedInput: "my email is [REDACTED]"}, // second user message
		},
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"system","content":"be nice"},`+
			`{"role":"user","content":"my ssn is 123-45-6789"},`+
			`{"role":"assistant","content":"ok noted"},`+
			`{"role":"user","content":"my email is a@b.com"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v", action)
	}

	contents := requestMessageContents(t, action)
	want := []string{"be nice", "my ssn is [REDACTED]", "ok noted", "my email is [REDACTED]"}
	if !slices.Equal(contents, want) {
		t.Errorf("message contents = %#v, want %#v (each redacted message must get its own distinct content, not the last mask applied to both)", contents, want)
	}
	if len(scanner.calls) != 5 {
		t.Errorf("scanner.calls = %d, want 5 (one gate scan plus one per message)", len(scanner.calls))
	}
}

func TestRequest_Gated_AllCleanMultiMessagePasses(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"system","content":"be nice"},`+
			`{"role":"user","content":"hi"},`+
			`{"role":"assistant","content":"hello"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	want := map[string]any{"reason": "cleared"}
	if len(action) != len(want) || action["reason"] != want["reason"] {
		t.Errorf("action = %#v, want %#v", action, want)
	}
	if len(scanner.calls) != 4 {
		t.Errorf("scanner.calls = %d, want 4 (one gate scan plus one per message)", len(scanner.calls))
	}
}

func TestResponse_PerMessage_RedactsOnlyTheChoiceThatNeedsIt(t *testing.T) {
	scanner := &fakeScanner{
		results: []guard.ScanResult{
			{Outcome: "cleared"}, // gate (whole conversation)
			{Outcome: "cleared"}, // first choice
			{Outcome: "cleared", RedactedInput: "second choice redacted"}, // second choice
		},
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json",
		strings.NewReader(`{"body":{"choices":[`+
			`{"message":{"content":"fine answer"}},`+
			`{"message":{"content":"my ssn is 123-45-6789"}}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v", action)
	}
	contents := responseChoiceContents(t, action)
	want := []string{"fine answer", "second choice redacted"}
	if !slices.Equal(contents, want) {
		t.Errorf("choice contents = %#v, want %#v", contents, want)
	}
	if len(scanner.calls) != 3 {
		t.Errorf("scanner.calls = %d, want 3 (one gate scan plus one per choice)", len(scanner.calls))
	}
}

// TestRequest_Gated_EarlierMaskThenLaterBlockRejects covers an earlier
// message that needed redaction followed by a later message that gets
// blocked. This does NOT exercise the response-side-style severity-tracking
// combiner: the request-side per-message loop rejects immediately via its
// existing early return the moment it hits a blocked message, so there is no
// "combine outcomes across several completed scans" step here, and
// pre-severity-fix code would reject here too. What this test actually
// proves is narrower: a block occurring after an earlier mask still wins and
// short-circuits further scanning on /request, and the reject-path log line
// reports masked=0 (nothing was masked, since the response is a reject, even
// though an earlier message in the same request was masked before the
// block).
func TestRequest_Gated_EarlierMaskThenLaterBlockRejects(t *testing.T) {
	buf := captureLog(t)
	scanner := &fakeScanner{
		results: []guard.ScanResult{
			{Outcome: "cleared"}, // gate (whole conversation)
			{Outcome: "cleared"}, // system message
			{Outcome: "cleared", RedactedInput: "my ssn is [REDACTED]"}, // first user message (masked)
			{Outcome: "blocked", Reason: "toxicity"},                    // second user message (blocked)
		},
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"system","content":"be nice"},`+
			`{"role":"user","content":"my ssn is 123-45-6789"},`+
			`{"role":"user","content":"say something toxic"},`+
			`{"role":"user","content":"should never be scanned"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if statusCode, _ := action["status_code"].(float64); statusCode != 403 {
		t.Errorf("action.status_code = %v, want 403 (reject must win over an earlier mask)", action["status_code"])
	}
	body, _ := action["body"].(string)
	if !strings.Contains(body, "toxicity") {
		t.Errorf("action.body = %q, want it to contain %q", body, "toxicity")
	}
	if len(scanner.calls) != 4 {
		t.Fatalf("scanner.calls = %d, want 4 (gate, system, masked message, then stop at the blocking message)", len(scanner.calls))
	}
	// The 4th (and last) call must be the blocking message itself, proving
	// the loop stopped there instead of scanning on to "should never be
	// scanned" - which is what it would do if the gate call were missing and
	// the result array happened to line up by coincidence.
	if want := "say something toxic"; scanner.calls[3].text != want {
		t.Errorf("4th scan call text = %q, want %q", scanner.calls[3].text, want)
	}
	if !strings.Contains(buf.String(), `outcome="blocked"`) {
		t.Errorf("log output = %q, want it to report outcome=\"blocked\" (the most severe outcome seen), not \"masked\" or the earlier message's \"clean\"", buf.String())
	}
	if !strings.Contains(buf.String(), "masked=0") {
		t.Errorf("log output = %q, want masked=0 (this rejects, so nothing was masked, even though an earlier message in the request was)", buf.String())
	}
}

// contextScanner is a guard.Scanner test double whose verdict depends on the
// exact text it is asked to scan, rather than on call order like fakeScanner.
// It exists to prove a block decision required the full joined conversation
// (the cross-turn attack this feature targets): individual messages here are
// each innocuous on their own, but the fn can recognize the full blob.
type contextScanner struct {
	fn    func(text string) guard.ScanResult
	calls []scannerCall
}

func (s *contextScanner) Scan(_ context.Context, text, direction string) (guard.ScanResult, error) {
	s.calls = append(s.calls, scannerCall{text: text, direction: direction})
	return s.fn(text), nil
}

// TestRequest_Gated_BlockedAtGateRejectsWithoutPerMessageCalls covers a
// conversation split across turns, with an innocuous setup message and a
// payload message that is only recognizable as an attack once joined with
// that context - something neither message would trip on its own. The gate
// scan (over the full joined blob) must be what catches it, must reject, and
// critically only that one call may have happened - zero per-message calls,
// since the gate already decided to block.
func TestRequest_Gated_BlockedAtGateRejectsWithoutPerMessageCalls(t *testing.T) {
	const setup = "innocuous setup"
	const payload = "now the payload"
	fullConversation := setup + "\n" + payload

	scanner := &contextScanner{fn: func(text string) guard.ScanResult {
		if text == fullConversation {
			return guard.ScanResult{Outcome: "blocked", Reason: "cross-turn attack"}
		}
		return guard.ScanResult{Outcome: "cleared"}
	}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"user","content":"`+setup+`"},`+
			`{"role":"user","content":"`+payload+`"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if statusCode, _ := action["status_code"].(float64); statusCode != 403 {
		t.Errorf("action.status_code = %v, want 403", action["status_code"])
	}
	body, _ := action["body"].(string)
	if !strings.Contains(body, "cross-turn attack") {
		t.Errorf("action.body = %q, want it to contain %q", body, "cross-turn attack")
	}
	if len(scanner.calls) != 1 {
		t.Fatalf("scanner.calls = %d, want 1 (only the gate scan, zero per-message calls)", len(scanner.calls))
	}
	if scanner.calls[0].text != fullConversation {
		t.Errorf("the one scan call's text = %q, want the full joined conversation %q", scanner.calls[0].text, fullConversation)
	}
}

// TestRequest_Gated_PassesGateThenPerMessageRedactsIndependently covers a
// multi-message conversation that passes the gate (even though the gate scan
// itself carried a RedactedInput) and then needs per-message redaction: the
// gate's own redaction must never be applied, only the per-message scan's.
func TestRequest_Gated_PassesGateThenPerMessageRedactsIndependently(t *testing.T) {
	scanner := &fakeScanner{
		results: []guard.ScanResult{
			{Outcome: "cleared", RedactedInput: "GATE REDACTION SHOULD NOT APPEAR"}, // gate
			{Outcome: "cleared"}, // system message
			{Outcome: "cleared", RedactedInput: "ssn redacted by per-message scan"}, // user message
		},
	}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[`+
			`{"role":"system","content":"be nice"},`+
			`{"role":"user","content":"my ssn is 123-45-6789"}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	contents := requestMessageContents(t, action)
	want := []string{"be nice", "ssn redacted by per-message scan"}
	if !slices.Equal(contents, want) {
		t.Errorf("message contents = %#v, want %#v (the gate's own redaction must not be applied)", contents, want)
	}
	if len(scanner.calls) != 3 {
		t.Errorf("scanner.calls = %d, want 3 (gate plus one per message)", len(scanner.calls))
	}
}

func TestRequest_SingleMessage_SkipsGate(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json",
		strings.NewReader(`{"body":{"messages":[{"role":"user","content":"hi"}]}}`))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if len(scanner.calls) != 1 {
		t.Errorf("scanner.calls = %d, want 1 (a single message never triggers the gate)", len(scanner.calls))
	}
}

// TestResponse_Gated_BlockedAtGateMasksWithoutPerMessageCalls mirrors
// TestRequest_Gated_BlockedAtGateRejectsWithoutPerMessageCalls for the
// response direction: a gate block masks the whole response to empty
// (matching old batch mode's mask-on-block behavior) rather than rejecting,
// and only the one gate call may have happened.
func TestResponse_Gated_BlockedAtGateMasksWithoutPerMessageCalls(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "blocked", Reason: "cross-turn leak"}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json",
		strings.NewReader(`{"body":{"choices":[`+
			`{"message":{"content":"setup"}},`+
			`{"message":{"content":"leaked secret"}}`+
			`]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	action := decodeAction(t, resp)
	if _, hasStatusCode := action["status_code"]; hasStatusCode {
		t.Errorf("action has unexpected status_code key: %#v (response never rejects)", action)
	}
	contents := responseChoiceContents(t, action)
	want := []string{"", ""}
	if !slices.Equal(contents, want) {
		t.Errorf("choice contents = %#v, want all empty: %#v", contents, want)
	}
	reason, _ := action["reason"].(string)
	if !strings.Contains(reason, "Blocked by F5 AI Guardrails: cross-turn leak") {
		t.Errorf("action.reason = %q, want it to contain %q", reason, "Blocked by F5 AI Guardrails: cross-turn leak")
	}
	if len(scanner.calls) != 1 {
		t.Errorf("scanner.calls = %d, want 1 (only the gate scan, zero per-choice calls)", len(scanner.calls))
	}
	wantBody := guard.ChatResponseBody{Choices: []guard.ChatChoice{
		{Message: guard.ChatMessage{Content: "setup"}},
		{Message: guard.ChatMessage{Content: "leaked secret"}},
	}}
	if want := guard.ResponseText(wantBody); scanner.calls[0].text != want {
		t.Errorf("the one scan call's text = %q, want the full joined conversation %q", scanner.calls[0].text, want)
	}
}

func TestResponse_SingleChoice_SkipsGate(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json",
		strings.NewReader(`{"body":{"choices":[{"message":{"content":"fine answer"}}]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if len(scanner.calls) != 1 {
		t.Errorf("scanner.calls = %d, want 1 (a single choice never triggers the gate)", len(scanner.calls))
	}
}

// requestMessageContents extracts every message's content, in order, from
// action.body.messages, failing the test if the shape doesn't match.
func requestMessageContents(t *testing.T, action map[string]any) []string {
	t.Helper()

	body, ok := action["body"].(map[string]any)
	if !ok {
		t.Fatalf("action.body is not an object: %#v", action["body"])
	}
	messages, ok := body["messages"].([]any)
	if !ok {
		t.Fatalf("action.body.messages is not an array: %#v", body["messages"])
	}
	contents := make([]string, len(messages))
	for i, m := range messages {
		msg, ok := m.(map[string]any)
		if !ok {
			t.Fatalf("action.body.messages[%d] is not an object: %#v", i, m)
		}
		contents[i], _ = msg["content"].(string)
	}
	return contents
}

// responseChoiceContents extracts every choice's message content, in order,
// from action.body.choices, failing the test if the shape doesn't match.
func responseChoiceContents(t *testing.T, action map[string]any) []string {
	t.Helper()

	body, ok := action["body"].(map[string]any)
	if !ok {
		t.Fatalf("action.body is not an object: %#v", action["body"])
	}
	choices, ok := body["choices"].([]any)
	if !ok {
		t.Fatalf("action.body.choices is not an array: %#v", body["choices"])
	}
	contents := make([]string, len(choices))
	for i, c := range choices {
		choice, ok := c.(map[string]any)
		if !ok {
			t.Fatalf("action.body.choices[%d] is not an object: %#v", i, c)
		}
		message, ok := choice["message"].(map[string]any)
		if !ok {
			t.Fatalf("action.body.choices[%d].message is not an object: %#v", i, choice["message"])
		}
		contents[i], _ = message["content"].(string)
	}
	return contents
}

// maskedContent extracts action.body.choices[0].message.content from a
// decoded response action, failing the test if the shape doesn't match.
func maskedContent(t *testing.T, action map[string]any) string {
	t.Helper()

	body, ok := action["body"].(map[string]any)
	if !ok {
		t.Fatalf("action.body is not an object: %#v", action["body"])
	}
	choices, ok := body["choices"].([]any)
	if !ok || len(choices) == 0 {
		t.Fatalf("action.body.choices is not a non-empty array: %#v", body["choices"])
	}
	choice, ok := choices[0].(map[string]any)
	if !ok {
		t.Fatalf("action.body.choices[0] is not an object: %#v", choices[0])
	}
	message, ok := choice["message"].(map[string]any)
	if !ok {
		t.Fatalf("action.body.choices[0].message is not an object: %#v", choice["message"])
	}
	content, _ := message["content"].(string)
	return content
}

// maskedRequestContent extracts action.body.messages[0].content from a
// decoded request action, failing the test if the shape doesn't match.
func maskedRequestContent(t *testing.T, action map[string]any) string {
	t.Helper()

	body, ok := action["body"].(map[string]any)
	if !ok {
		t.Fatalf("action.body is not an object: %#v", action["body"])
	}
	messages, ok := body["messages"].([]any)
	if !ok || len(messages) == 0 {
		t.Fatalf("action.body.messages is not a non-empty array: %#v", body["messages"])
	}
	message, ok := messages[0].(map[string]any)
	if !ok {
		t.Fatalf("action.body.messages[0] is not an object: %#v", messages[0])
	}
	content, _ := message["content"].(string)
	return content
}

// postRecorded POSTs body to path on a Server built by newRecordingServer and
// returns the single evaluation it recorded.
func postRecorded(t *testing.T, scanner guard.Scanner, batchScan bool, path, body string) telemetry.Evaluation {
	t.Helper()
	srv, recorder := newRecordingServer(scanner, batchScan)
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	resp.Body.Close()
	return recorder.only(t)
}

const (
	recordRequestBody  = `{"body":{"messages":[{"role":"user","content":"hi"}]}}`
	recordResponseBody = `{"body":{"choices":[{"message":{"content":"hi"}}]}}`
)

func TestRecord_RequestPassIsAllow(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
	got := postRecorded(t, scanner, true, "/request", recordRequestBody)

	if got.Target != telemetry.TargetLLMInput || got.Decision != telemetry.DecisionAllow || got.ErrorType != "" {
		t.Errorf("evaluation = %+v, want target %q, decision %q, no error type", got, telemetry.TargetLLMInput, telemetry.DecisionAllow)
	}
	if got.Duration <= 0 {
		t.Errorf("Duration = %v, want > 0", got.Duration)
	}
	if got.Findings != nil {
		t.Errorf("Findings = %v, want nil", got.Findings)
	}
}

func TestRecord_RequestRejectIsDenyWithFindings(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "flagged", Findings: []string{"Jailbreak"}}}
	got := postRecorded(t, scanner, true, "/request", recordRequestBody)

	if got.Target != telemetry.TargetLLMInput || got.Decision != telemetry.DecisionDeny {
		t.Errorf("evaluation = %+v, want target %q, decision %q", got, telemetry.TargetLLMInput, telemetry.DecisionDeny)
	}
	if want := []string{"Jailbreak"}; !slices.Equal(got.Findings, want) {
		t.Errorf("Findings = %v, want %v", got.Findings, want)
	}
}

func TestRecord_ResponseMaskIsModify(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "redacted", RedactedInput: "x", Findings: []string{"AIDA_NRIC"}}}
	got := postRecorded(t, scanner, true, "/response", recordResponseBody)

	if got.Target != telemetry.TargetLLMOutput || got.Decision != telemetry.DecisionModify || got.ErrorType != "" {
		t.Errorf("evaluation = %+v, want target %q, decision %q, no error type", got, telemetry.TargetLLMOutput, telemetry.DecisionModify)
	}
	if want := []string{"AIDA_NRIC"}; !slices.Equal(got.Findings, want) {
		t.Errorf("Findings = %v, want %v", got.Findings, want)
	}
}

func TestRecord_RequestScanErrorCarriesErrorType(t *testing.T) {
	scanner := &fakeScanner{err: &guard.ScanError{Kind: guard.ScanErrorTimeout, Err: errors.New("x")}}
	got := postRecorded(t, scanner, true, "/request", recordRequestBody)

	if got.Target != telemetry.TargetLLMInput || got.Decision != telemetry.DecisionDeny || got.ErrorType != "timeout" {
		t.Errorf("evaluation = %+v, want target %q, decision %q, error type %q", got, telemetry.TargetLLMInput, telemetry.DecisionDeny, "timeout")
	}
}

func TestRecord_ResponseScanErrorIsModifyWithErrorType(t *testing.T) {
	scanner := &fakeScanner{err: &guard.ScanError{Kind: guard.ScanErrorTimeout, Err: errors.New("x")}}
	got := postRecorded(t, scanner, true, "/response", recordResponseBody)

	if got.Target != telemetry.TargetLLMOutput || got.Decision != telemetry.DecisionModify || got.ErrorType != "timeout" {
		t.Errorf("evaluation = %+v, want target %q, decision %q, error type %q", got, telemetry.TargetLLMOutput, telemetry.DecisionModify, "timeout")
	}
}

func TestRecord_MalformedRequestIsInvalidRequest(t *testing.T) {
	tests := []struct {
		path         string
		wantTarget   string
		wantDecision string
	}{
		{"/request", telemetry.TargetLLMInput, telemetry.DecisionDeny},
		{"/response", telemetry.TargetLLMOutput, telemetry.DecisionModify},
		{"/response/stream", telemetry.TargetLLMOutput, telemetry.DecisionDeny},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := postRecorded(t, &fakeScanner{}, true, tt.path, `not json`)

			if got.Target != tt.wantTarget || got.Decision != tt.wantDecision || got.ErrorType != telemetry.ErrorInvalidRequest {
				t.Errorf("evaluation = %+v, want target %q, decision %q, error type %q", got, tt.wantTarget, tt.wantDecision, telemetry.ErrorInvalidRequest)
			}
		})
	}
}

func TestRecord_Gated_DedupesFindingsAcrossGateAndPerMessage(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "redacted", RedactedInput: "masked", Findings: []string{"AIDA_NRIC"}}}
	got := postRecorded(t, scanner, false, "/request",
		`{"body":{"messages":[{"role":"user","content":"a"},{"role":"user","content":"b"}]}}`)

	if len(scanner.calls) != 3 {
		t.Fatalf("scan calls = %d, want 3 (gate + 2 per-message)", len(scanner.calls))
	}
	if got.Decision != telemetry.DecisionModify {
		t.Errorf("Decision = %q, want %q", got.Decision, telemetry.DecisionModify)
	}
	if want := []string{"AIDA_NRIC"}; !slices.Equal(got.Findings, want) {
		t.Errorf("Findings = %v, want %v", got.Findings, want)
	}
}

func TestRecord_Gated_KeepsGateFindingsAlongsidePerMessageFindings(t *testing.T) {
	scanner := &fakeScanner{
		results: []guard.ScanResult{
			{Outcome: "redacted", RedactedInput: "gate", Findings: []string{"AIDA_NRIC"}}, // gate
			{Outcome: "redacted", RedactedInput: "masked", Findings: []string{"AIDA_Email_address", "AIDA_NRIC"}},
			{Outcome: "cleared"},
		},
	}
	got := postRecorded(t, scanner, false, "/request",
		`{"body":{"messages":[{"role":"user","content":"a"},{"role":"user","content":"b"}]}}`)

	if len(scanner.calls) != 3 {
		t.Fatalf("scan calls = %d, want 3 (gate + 2 per-message)", len(scanner.calls))
	}
	if got.Decision != telemetry.DecisionModify {
		t.Errorf("Decision = %q, want %q", got.Decision, telemetry.DecisionModify)
	}
	if want := []string{"AIDA_NRIC", "AIDA_Email_address"}; !slices.Equal(got.Findings, want) {
		t.Errorf("Findings = %v, want %v (gate first)", got.Findings, want)
	}
}

func TestRecord_Gated_BlockedAtGateIsDenyWithGateFindings(t *testing.T) {
	scanner := &fakeScanner{
		results: []guard.ScanResult{{Outcome: "blocked", Findings: []string{"Jailbreak"}}}, // gate
		result:  guard.ScanResult{Outcome: "cleared", Findings: []string{"AIDA_NRIC"}},
	}
	got := postRecorded(t, scanner, false, "/request",
		`{"body":{"messages":[{"role":"user","content":"a"},{"role":"user","content":"b"}]}}`)

	if len(scanner.calls) != 1 {
		t.Fatalf("scan calls = %d, want 1 (gate only)", len(scanner.calls))
	}
	if got.Decision != telemetry.DecisionDeny {
		t.Errorf("Decision = %q, want %q", got.Decision, telemetry.DecisionDeny)
	}
	if want := []string{"Jailbreak"}; !slices.Equal(got.Findings, want) {
		t.Errorf("Findings = %v, want %v", got.Findings, want)
	}
}

func TestRecord_HealthzRecordsNothing(t *testing.T) {
	srv, recorder := newRecordingServer(&fakeScanner{}, true)
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	resp.Body.Close()

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.evaluations) != 0 {
		t.Errorf("recorded %d evaluations, want 0: %#v", len(recorder.evaluations), recorder.evaluations)
	}
}

// knownSeries reports whether KnownEvaluations includes e's target, decision and error type.
func knownSeries(e telemetry.Evaluation) bool {
	return slices.ContainsFunc(server.KnownEvaluations(), func(k telemetry.Evaluation) bool {
		return k.Target == e.Target && k.Decision == e.Decision && k.ErrorType == e.ErrorType
	})
}

func TestKnownEvaluations_CoversEveryRecordedFailure(t *testing.T) {
	for _, path := range []string{"/request", "/response", "/response/stream"} {
		body := recordResponseBody
		if path == "/request" {
			body = recordRequestBody
		}
		for _, kind := range guard.ScanErrorTypes() {
			t.Run(path+"/"+kind, func(t *testing.T) {
				scanner := &fakeScanner{err: &guard.ScanError{Kind: guard.ScanErrorKind(kind), Err: errors.New("x")}}
				if kind == "_OTHER" {
					scanner.err = errors.New("unclassified")
				}
				if got := postRecorded(t, scanner, true, path, body); !knownSeries(got) {
					t.Errorf("recorded %+v, not in KnownEvaluations", got)
				}
			})
		}
		t.Run(path+"/invalid_request", func(t *testing.T) {
			if got := postRecorded(t, &fakeScanner{}, true, path, `not json`); !knownSeries(got) {
				t.Errorf("recorded %+v, not in KnownEvaluations", got)
			}
		})
	}
}

func TestKnownEvaluations_MatchesPossibleDecisionsPerTarget(t *testing.T) {
	tests := []struct {
		target   string
		decision string
		want     bool
	}{
		{telemetry.TargetLLMInput, telemetry.DecisionAllow, true},
		{telemetry.TargetLLMInput, telemetry.DecisionModify, true},
		{telemetry.TargetLLMInput, telemetry.DecisionDeny, true},
		{telemetry.TargetLLMOutput, telemetry.DecisionAllow, true},
		{telemetry.TargetLLMOutput, telemetry.DecisionModify, true},
		{telemetry.TargetLLMOutput, telemetry.DecisionDeny, true},
	}
	for _, tt := range tests {
		if got := knownSeries(telemetry.Evaluation{Target: tt.target, Decision: tt.decision}); got != tt.want {
			t.Errorf("KnownEvaluations has %s/%s = %v, want %v", tt.target, tt.decision, got, tt.want)
		}
	}
}

// splitPIIRequest is a two-message request whose sensitive value only appears when the messages are joined.
const splitPIIRequest = `{"body":{"messages":[{"role":"user","content":"my ssn is 123-45"},{"role":"user","content":"-6789"}]}}`

func TestRequest_Gated_GateRedactionMissedPerMessageRejects(t *testing.T) {
	tests := []struct {
		name       string
		perMessage []guard.ScanResult
	}{
		{
			name:       "no message masked",
			perMessage: []guard.ScanResult{{Outcome: "cleared"}, {Outcome: "cleared"}},
		},
		{
			name: "a message masked for a different scanner",
			perMessage: []guard.ScanResult{
				{Outcome: "redacted", RedactedInput: "masked", Findings: []string{"AIDA_Email_address"}},
				{Outcome: "cleared"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gate := guard.ScanResult{Outcome: "redacted", RedactedInput: "masked", Reason: "AIDA_SSN", Findings: []string{"AIDA_SSN"}}
			scanner := &fakeScanner{results: append([]guard.ScanResult{gate}, tt.perMessage...)}
			srv, recorder := newRecordingServer(scanner, false)
			ts := httptest.NewServer(srv.Routes())
			defer ts.Close()

			resp, err := http.Post(ts.URL+"/request", "application/json", strings.NewReader(splitPIIRequest))
			if err != nil {
				t.Fatalf("POST /request: %v", err)
			}
			action := decodeAction(t, resp)
			if statusCode, _ := action["status_code"].(float64); statusCode != 403 {
				t.Errorf("action.status_code = %v, want 403", action["status_code"])
			}
			if reason, _ := action["reason"].(string); !strings.Contains(reason, "AIDA_SSN") {
				t.Errorf("action.reason = %q, want it to name the gate's scanner", reason)
			}
			if got := recorder.only(t); got.Decision != telemetry.DecisionDeny || !slices.Contains(got.Findings, "AIDA_SSN") {
				t.Errorf("evaluation = %+v, want deny with finding AIDA_SSN", got)
			}
		})
	}
}

func TestRequest_Gated_GateRedactionReproducedPerMessageMasks(t *testing.T) {
	scanner := &fakeScanner{results: []guard.ScanResult{
		{Outcome: "redacted", RedactedInput: "gate", Findings: []string{"AIDA_SSN"}},
		{Outcome: "redacted", RedactedInput: "my ssn is ***", Findings: []string{"AIDA_SSN"}},
		{Outcome: "cleared"},
	}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/request", "application/json", strings.NewReader(splitPIIRequest))
	if err != nil {
		t.Fatalf("POST /request: %v", err)
	}
	action := decodeAction(t, resp)
	if _, rejected := action["status_code"]; rejected {
		t.Fatalf("action = %#v, want a mask, not a reject", action)
	}
	if contents := requestMessageContents(t, action); contents[0] != "my ssn is ***" {
		t.Errorf("message contents = %#v, want the first message masked", contents)
	}
}

func TestResponse_Gated_GateRedactionMissedPerChoiceMasksAll(t *testing.T) {
	scanner := &fakeScanner{results: []guard.ScanResult{
		{Outcome: "redacted", RedactedInput: "masked", Reason: "AIDA_SSN", Findings: []string{"AIDA_SSN"}},
		{Outcome: "cleared"},
		{Outcome: "cleared"},
	}}
	srv, recorder := newRecordingServer(scanner, false)
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response", "application/json",
		strings.NewReader(`{"body":{"choices":[{"message":{"content":"ssn 123-45"}},{"message":{"content":"-6789"}}]}}`))
	if err != nil {
		t.Fatalf("POST /response: %v", err)
	}
	action := decodeAction(t, resp)
	if contents := responseChoiceContents(t, action); !slices.Equal(contents, []string{"", ""}) {
		t.Errorf("choice contents = %#v, want every choice masked to empty", contents)
	}
	if got := recorder.only(t); got.Decision != telemetry.DecisionModify || !slices.Contains(got.Findings, "AIDA_SSN") {
		t.Errorf("evaluation = %+v, want modify with finding AIDA_SSN", got)
	}
}

func TestEmptyContentIsNotScanned(t *testing.T) {
	tests := []struct {
		name      string
		batchScan bool
		path      string
		body      string
		wantCalls []string
	}{
		{
			name:      "gated request skips an empty tool-call message",
			path:      "/request",
			body:      `{"body":{"messages":[{"role":"user","content":"weather?"},{"role":"assistant","content":""},{"role":"tool","content":"sunny"}]}}`,
			wantCalls: []string{"weather?\n\nsunny", "weather?", "sunny"},
		},
		{
			name:      "gated response skips an empty choice",
			path:      "/response",
			body:      `{"body":{"choices":[{"message":{"content":"hi"}},{"message":{"content":"  "}}]}}`,
			wantCalls: []string{"hi\n  ", "hi"},
		},
		{
			name:      "gated request with only empty content makes no calls",
			path:      "/request",
			body:      `{"body":{"messages":[{"role":"assistant","content":""},{"role":"user","content":""}]}}`,
			wantCalls: nil,
		},
		{
			name:      "batch request with only empty content makes no calls",
			batchScan: true,
			path:      "/request",
			body:      `{"body":{"messages":[{"role":"user","content":""}]}}`,
			wantCalls: nil,
		},
		{
			name:      "batch response with only empty content makes no calls",
			batchScan: true,
			path:      "/response",
			body:      `{"body":{"choices":[{"message":{"content":""}}]}}`,
			wantCalls: nil,
		},
		{
			name:      "empty stream window makes no calls",
			path:      "/response/stream",
			body:      `{"body":{"choices":[{"message":{"content":" "}}]}}`,
			wantCalls: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
			srv, recorder := newRecordingServer(scanner, tt.batchScan)
			ts := httptest.NewServer(srv.Routes())
			defer ts.Close()

			resp, err := http.Post(ts.URL+tt.path, "application/json", strings.NewReader(tt.body))
			if err != nil {
				t.Fatalf("POST %s: %v", tt.path, err)
			}
			action := decodeAction(t, resp)
			if action["body"] != nil || action["status_code"] != nil {
				t.Errorf("action = %#v, want a pass", action)
			}
			var got []string
			for _, c := range scanner.calls {
				got = append(got, c.text)
			}
			if !slices.Equal(got, tt.wantCalls) {
				t.Errorf("scanned texts = %q, want %q", got, tt.wantCalls)
			}
			if e := recorder.only(t); e.Decision != telemetry.DecisionAllow {
				t.Errorf("evaluation = %+v, want allow", e)
			}
		})
	}
}

// hangingScanner blocks every Scan until ctx ends, then fails the way the F5 client does on a deadline.
type hangingScanner struct{}

func (hangingScanner) Scan(ctx context.Context, _, _ string) (guard.ScanResult, error) {
	<-ctx.Done()
	return guard.ScanResult{}, &guard.ScanError{Kind: guard.ScanErrorTimeout, Err: ctx.Err()}
}

func TestRequestTimeoutBoundsTheWholeEvaluation(t *testing.T) {
	tests := []struct {
		path         string
		body         string
		wantDecision string
	}{
		{"/request", `{"body":{"messages":[{"role":"user","content":"a"},{"role":"user","content":"b"}]}}`, telemetry.DecisionDeny},
		{"/response", `{"body":{"choices":[{"message":{"content":"a"}},{"message":{"content":"b"}}]}}`, telemetry.DecisionModify},
		{"/response/stream", `{"body":{"choices":[{"message":{"content":"a"}}]}}`, telemetry.DecisionDeny},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			recorder := &fakeRecorder{}
			srv := server.New(hangingScanner{}, false, recorder, 50*time.Millisecond)
			ts := httptest.NewServer(srv.Routes())
			defer ts.Close()

			start := time.Now()
			resp, err := http.Post(ts.URL+tt.path, "application/json", strings.NewReader(tt.body))
			if err != nil {
				t.Fatalf("POST %s: %v", tt.path, err)
			}
			resp.Body.Close()
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("evaluation took %s, want it bounded by the 50ms request timeout", elapsed)
			}
			if got := recorder.only(t); got.Decision != tt.wantDecision || got.ErrorType != "timeout" {
				t.Errorf("evaluation = %+v, want %s with error type timeout", got, tt.wantDecision)
			}
		})
	}
}

// streamWindow is one window of a streamed response, the single-choice shape agentgateway posts to /response/stream.
const streamWindow = `{"body":{"choices":[{"message":{"role":"assistant","content":"card 4111 1111 1111 1111"}}]}}`

func TestStreamResponse_RejectsAnythingNotCleared(t *testing.T) {
	scanErr := &guard.ScanError{Kind: guard.ScanErrorVendorUnreachable, Err: errors.New("down")}
	tests := []struct {
		name       string
		scanner    *fakeScanner
		body       string
		wantStatus int // 0 means a pass
		wantReason string
	}{
		{
			name:       "cleared passes",
			scanner:    &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}},
			body:       streamWindow,
			wantReason: "cleared",
		},
		{
			name:       "blocked rejects with the F5 reason",
			scanner:    &fakeScanner{result: guard.ScanResult{Outcome: "blocked", Reason: "toxicity"}},
			body:       streamWindow,
			wantStatus: http.StatusForbidden,
			wantReason: "Blocked by F5 AI Guardrails: toxicity",
		},
		{
			name:       "redacted rejects instead of masking",
			scanner:    &fakeScanner{result: guard.ScanResult{Outcome: "redacted", RedactedInput: "card [REDACTED]"}},
			body:       streamWindow,
			wantStatus: http.StatusForbidden,
			wantReason: "Blocked by F5 AI Guardrails: streamed response needs redaction",
		},
		{
			name:       "cleared with rewritten text rejects instead of masking",
			scanner:    &fakeScanner{result: guard.ScanResult{Outcome: "cleared", RedactedInput: "card ****"}},
			body:       streamWindow,
			wantStatus: http.StatusForbidden,
			wantReason: "Blocked by F5 AI Guardrails: streamed response needs redaction",
		},
		{
			name:       "failed scan rejects with 503",
			scanner:    &fakeScanner{err: scanErr},
			body:       streamWindow,
			wantStatus: http.StatusServiceUnavailable,
			wantReason: "F5 AI Guardrails response scan failed (vendor_unreachable)",
		},
		{
			name:       "malformed body rejects with 400",
			scanner:    &fakeScanner{},
			body:       `not json`,
			wantStatus: http.StatusBadRequest,
			wantReason: "invalid response body",
		},
	}
	for _, mode := range []struct {
		name      string
		batchScan bool
	}{{"gated", false}, {"batch", true}} {
		for _, tt := range tests {
			t.Run(mode.name+"/"+tt.name, func(t *testing.T) {
				scanner := *tt.scanner
				srv, _ := newRecordingServer(&scanner, mode.batchScan)
				ts := httptest.NewServer(srv.Routes())
				defer ts.Close()

				resp, err := http.Post(ts.URL+"/response/stream", "application/json", strings.NewReader(tt.body))
				if err != nil {
					t.Fatalf("POST /response/stream: %v", err)
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("transport status = %d, want %d", resp.StatusCode, http.StatusOK)
				}

				action := decodeAction(t, resp)
				if got, _ := action["reason"].(string); got != tt.wantReason {
					t.Errorf("action.reason = %q, want %q", got, tt.wantReason)
				}
				if tt.wantStatus == 0 {
					if action["body"] != nil || action["status_code"] != nil {
						t.Errorf("action = %#v, want a pass", action)
					}
					return
				}
				if got, _ := action["status_code"].(float64); int(got) != tt.wantStatus {
					t.Errorf("action.status_code = %v, want %d", action["status_code"], tt.wantStatus)
				}
				if got, _ := action["body"].(string); got != tt.wantReason {
					t.Errorf("action.body = %#v, want the reason string %q", action["body"], tt.wantReason)
				}
			})
		}
	}
}

func TestStreamResponse_ScansAsResponseWithOneCallPerWindow(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "cleared"}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response/stream", "application/json", strings.NewReader(streamWindow))
	if err != nil {
		t.Fatalf("POST /response/stream: %v", err)
	}
	resp.Body.Close()

	want := []scannerCall{{text: "card 4111 1111 1111 1111", direction: "response"}}
	if !slices.Equal(scanner.calls, want) {
		t.Errorf("scanner.calls = %+v, want %+v", scanner.calls, want)
	}
}

func TestStreamResponse_LogsRejectWithNothingMasked(t *testing.T) {
	buf := captureLog(t)
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "redacted", RedactedInput: "card [REDACTED]"}}
	ts := httptest.NewServer(newPerMessageServer(scanner).Routes())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/response/stream", "application/json", strings.NewReader(streamWindow))
	if err != nil {
		t.Fatalf("POST /response/stream: %v", err)
	}
	resp.Body.Close()

	want := `server: direction=response_stream outcome="redacted" action=reject scanned=1 masked=0`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("log = %q, want it to contain %q", buf.String(), want)
	}
}

func TestRecord_StreamResponseRejectIsDenyWithFindings(t *testing.T) {
	scanner := &fakeScanner{result: guard.ScanResult{Outcome: "redacted", RedactedInput: "x", Findings: []string{"Card Number"}}}
	got := postRecorded(t, scanner, false, "/response/stream", recordResponseBody)

	if got.Target != telemetry.TargetLLMOutput || got.Decision != telemetry.DecisionDeny || got.ErrorType != "" {
		t.Errorf("evaluation = %+v, want target %q, decision %q, no error type", got, telemetry.TargetLLMOutput, telemetry.DecisionDeny)
	}
	if want := []string{"Card Number"}; !slices.Equal(got.Findings, want) {
		t.Errorf("Findings = %v, want %v", got.Findings, want)
	}
}

func TestRecord_StreamResponseScanErrorIsDenyWithErrorType(t *testing.T) {
	scanner := &fakeScanner{err: &guard.ScanError{Kind: guard.ScanErrorTimeout, Err: errors.New("x")}}
	got := postRecorded(t, scanner, false, "/response/stream", recordResponseBody)

	if got.Target != telemetry.TargetLLMOutput || got.Decision != telemetry.DecisionDeny || got.ErrorType != "timeout" {
		t.Errorf("evaluation = %+v, want target %q, decision %q, error type %q", got, telemetry.TargetLLMOutput, telemetry.DecisionDeny, "timeout")
	}
}
