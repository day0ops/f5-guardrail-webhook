package f5client_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/day0ops/f5-guardrail-webhook/internal/f5client"
	"github.com/day0ops/f5-guardrail-webhook/internal/guard"
)

func TestScan_SendsExpectedRequestShape(t *testing.T) {
	type wantBody struct {
		Input         string `json:"input"`
		Project       string `json:"project"`
		ScanDirection string `json:"scanDirection"`
		FlagOnly      bool   `json:"flagOnly"`
		Verbose       bool   `json:"verbose"`
	}
	want := wantBody{Input: "hello", Project: "demo-project", ScanDirection: "request", FlagOnly: false, Verbose: true}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/backend/v1/scans" {
			t.Errorf("path = %s, want /backend/v1/scans", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("Authorization = %q, want %q", got, "Bearer test-token")
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q, want %q", got, "application/json")
		}

		var body wantBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request body: %v", err)
		} else if body != want {
			t.Errorf("request body = %+v, want %+v", body, want)
		}

		fmt.Fprint(w, `{"result":{"outcome":"cleared"}}`)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	got, err := client.Scan(context.Background(), "hello", "request")
	if err != nil {
		t.Fatalf("Scan() error = %v, want nil", err)
	}
	if got.Outcome != "cleared" {
		t.Errorf("Outcome = %q, want %q", got.Outcome, "cleared")
	}
}

func TestNew_TrimsTrailingSlashFromBaseURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/backend/v1/scans" {
			t.Errorf("path = %s, want /backend/v1/scans (a trailing slash in baseURL must not double up)", r.URL.Path)
		}
		fmt.Fprint(w, `{"result":{"outcome":"cleared"}}`)
	}))
	defer server.Close()

	client := f5client.New(server.URL+"/", "test-token", "demo-project", time.Second)
	if _, err := client.Scan(context.Background(), "hello", "request"); err != nil {
		t.Fatalf("Scan() error = %v, want nil", err)
	}
}

func TestScan_ParsesOutcomeAndRedactedInput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":{"outcome":"blocked"},"redactedInput":"re-written text"}`)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	got, err := client.Scan(context.Background(), "hello", "request")
	if err != nil {
		t.Fatalf("Scan() error = %v, want nil", err)
	}
	if got.Outcome != "blocked" {
		t.Errorf("Outcome = %q, want %q", got.Outcome, "blocked")
	}
	if got.RedactedInput != "re-written text" {
		t.Errorf("RedactedInput = %q, want %q", got.RedactedInput, "re-written text")
	}
}

func TestScan_BuildsReasonFromFailedScannersOnly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":{"outcome":"redacted","scannerResults":[
			{"scannerName":"AIDA_NRIC","outcome":"failed"},
			{"scannerVersionMeta":{"name":"v_1"},"outcome":"failed"},
			{"scannerId":"regex-ssn","outcome":"failed"},
			{"outcome":"failed"},
			{"scannerName":"Jailbreak","outcome":"passed"}
		]},"redactedInput":"masked"}`)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	got, err := client.Scan(context.Background(), "hello", "request")
	if err != nil {
		t.Fatalf("Scan() error = %v, want nil", err)
	}
	want := "AIDA_NRIC, scanner, regex-ssn, scanner"
	if got.Reason != want {
		t.Errorf("Reason = %q, want %q", got.Reason, want)
	}
}

func TestScan_ReasonFallsBackToDefaultWhenScannerResultsEmpty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":{"outcome":"blocked","scannerResults":[]}}`)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	got, err := client.Scan(context.Background(), "hello", "request")
	if err != nil {
		t.Fatalf("Scan() error = %v, want nil", err)
	}
	want := "F5 AI Guardrails"
	if got.Reason != want {
		t.Errorf("Reason = %q, want %q", got.Reason, want)
	}
}

func TestScan_ReasonFallsBackToDefaultWhenNoScannerFailed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":{"outcome":"cleared","scannerResults":[
			{"scannerName":"Jailbreak","outcome":"passed"}
		]}}`)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	got, err := client.Scan(context.Background(), "hello", "request")
	if err != nil {
		t.Fatalf("Scan() error = %v, want nil", err)
	}
	want := "F5 AI Guardrails"
	if got.Reason != want {
		t.Errorf("Reason = %q, want %q", got.Reason, want)
	}
}

// TestScan_ParsesRealWorldRedactedResponse uses a trimmed real response captured from
// F5's hosted Scan API (us1.calypsoai.app), confirming the client decodes scannerName
// and per-scanner outcome correctly and ignores unknown fields.
func TestScan_ParsesRealWorldRedactedResponse(t *testing.T) {
	const body = `{
		"id": "01a2345d-b61f-705b-8bf3-4bbc771983c1",
		"result": {
			"outcome": "redacted",
			"scannerResults": [
				{
					"scannerId": "019513f3-45f9-707b-aa90-8584d73229e8",
					"scannerName": "Obfuscation",
					"scannerVersionMeta": {"id": "01a08b02-f57b-70e7-b475-d1ad65873609", "name": "2026-09"},
					"outcome": "passed",
					"data": {"type": "custom", "tokenUsage": 591}
				},
				{
					"scannerId": "019b00b0-37d1-70a1-af90-02190d25ea97",
					"scannerName": "AIDA_Email_address",
					"scannerVersionMeta": {"id": "019b00b0-37d1-70b7-aeab-adb28bcd0b19", "name": "v_1"},
					"outcome": "failed",
					"data": {"type": "regex", "matches": [[40, 57]]}
				},
				{
					"scannerId": "019b00b0-ba97-709d-b049-0fb3c38ee93d",
					"scannerName": "AIDA_Singapore_Mobile_Number",
					"outcome": "failed"
				},
				{
					"scannerId": "019b00b1-6e02-7062-8ec7-627003f518ca",
					"scannerName": "AIDA_Fax_Number",
					"outcome": "passed"
				},
				{
					"scannerId": "019b00b3-a136-70bf-8f0f-7a6b5b6152b4",
					"scannerName": "AIDA_NRIC",
					"outcome": "failed"
				},
				{
					"scannerId": "019b2f5b-78c5-7099-86cd-77b6e72dcce4",
					"scannerName": "AIDA_Name_Salutation",
					"outcome": "failed"
				}
			]
		},
		"redactedInput": "NRIC: *********, Name: ********, Email: *****************, Phone: *************"
	}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	got, err := client.Scan(context.Background(), "hello", "request")
	if err != nil {
		t.Fatalf("Scan() error = %v, want nil", err)
	}
	if got.Outcome != "redacted" {
		t.Errorf("Outcome = %q, want %q", got.Outcome, "redacted")
	}
	wantRedacted := "NRIC: *********, Name: ********, Email: *****************, Phone: *************"
	if got.RedactedInput != wantRedacted {
		t.Errorf("RedactedInput = %q, want %q", got.RedactedInput, wantRedacted)
	}
	wantReason := "AIDA_Email_address, AIDA_Singapore_Mobile_Number, AIDA_NRIC, AIDA_Name_Salutation"
	if got.Reason != wantReason {
		t.Errorf("Reason = %q, want %q", got.Reason, wantReason)
	}
	wantFindings := []string{"AIDA_Email_address", "AIDA_Singapore_Mobile_Number", "AIDA_NRIC", "AIDA_Name_Salutation"}
	if !reflect.DeepEqual(got.Findings, wantFindings) {
		t.Errorf("Findings = %v, want %v", got.Findings, wantFindings)
	}
}

func TestScan_FindingsEmptyWhenNoScannerFailed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":{"outcome":"cleared","scannerResults":[
			{"scannerName":"Jailbreak","outcome":"passed"}
		]}}`)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	got, err := client.Scan(context.Background(), "hello", "request")
	if err != nil {
		t.Fatalf("Scan() error = %v, want nil", err)
	}
	if len(got.Findings) != 0 {
		t.Errorf("Findings = %v, want empty", got.Findings)
	}
}

func TestScan_UnreachableVendorIsClassified(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := server.URL
	server.Close()

	client := f5client.New(url, "test-token", "demo-project", time.Second)
	_, err := client.Scan(context.Background(), "hello", "request")
	if err == nil {
		t.Fatal("Scan() error = nil, want non-nil for an unreachable vendor")
	}
	if got := guard.ScanErrorType(err); got != "vendor_unreachable" {
		t.Errorf("ScanErrorType() = %q, want %q", got, "vendor_unreachable")
	}
}

func TestScan_ReturnsErrorOnNon2xxStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	_, err := client.Scan(context.Background(), "hello", "request")
	if err == nil {
		t.Fatal("Scan() error = nil, want non-nil for a 500 response")
	}
	if got := guard.ScanErrorType(err); got != "vendor_http_error" {
		t.Errorf("ScanErrorType() = %q, want %q", got, "vendor_http_error")
	}
}

func TestScan_ReturnsErrorOnMalformedJSONBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "not json")
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
	_, err := client.Scan(context.Background(), "hello", "request")
	if err == nil {
		t.Fatal("Scan() error = nil, want non-nil for a malformed JSON body")
	}
	if got := guard.ScanErrorType(err); got != "vendor_invalid_response" {
		t.Errorf("ScanErrorType() = %q, want %q", got, "vendor_invalid_response")
	}
}

func TestScan_ReturnsErrorWhenContextDeadlineExceeded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", 10*time.Millisecond)

	// Backstop so this test can't hang if Scan ever stops honoring the client timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := client.Scan(ctx, "hello", "request")
	if err == nil {
		t.Fatal("Scan() error = nil, want non-nil when the request exceeds the client timeout")
	}
	if got := guard.ScanErrorType(err); got != "timeout" {
		t.Errorf("ScanErrorType() = %q, want %q", got, "timeout")
	}
}

func TestScan_CanceledContextIsClassifiedAsCanceled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	client := f5client.New(server.URL, "test-token", "demo-project", 2*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := client.Scan(ctx, "hello", "request")
	if err == nil {
		t.Fatal("Scan() error = nil, want non-nil when the caller cancels")
	}
	if got := guard.ScanErrorType(err); got != "canceled" {
		t.Errorf("ScanErrorType() = %q, want %q", got, "canceled")
	}
}

func TestScan_UnrecognisedOrIncompleteResponseFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"empty object", `{}`},
		{"empty outcome", `{"result":{"outcome":""}}`},
		{"unknown outcome", `{"result":{"outcome":"error"}}`},
		{"redacted without redactedInput", `{"result":{"outcome":"redacted"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, tt.body)
			}))
			defer server.Close()

			client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
			_, err := client.Scan(context.Background(), "hello", "request")
			if err == nil {
				t.Fatalf("Scan() error = nil, want a failure for %s", tt.body)
			}
			if got := guard.ScanErrorType(err); got != "vendor_invalid_response" {
				t.Errorf("ScanErrorType() = %q, want %q", got, "vendor_invalid_response")
			}
		})
	}
}

func TestScan_KnownOutcomesAreAcceptedCaseInsensitively(t *testing.T) {
	for _, outcome := range []string{"cleared", "Cleared", "blocked", "flagged", "rejected"} {
		t.Run(outcome, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"result":{"outcome":%q}}`, outcome)
			}))
			defer server.Close()

			client := f5client.New(server.URL, "test-token", "demo-project", time.Second)
			if _, err := client.Scan(context.Background(), "hello", "request"); err != nil {
				t.Fatalf("Scan() error = %v, want nil for outcome %q", err, outcome)
			}
		})
	}
}
