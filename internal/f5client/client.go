// Package f5client calls F5 AI Guardrails' hosted Scan API over HTTP.
package f5client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/day0ops/f5-guardrail-webhook/internal/guard"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// scanPath is the Scan API endpoint, relative to a Client's baseURL.
const scanPath = "/backend/v1/scans"

// defaultReason is used when a scan response has no failed scanner results to name.
const defaultReason = "F5 AI Guardrails"

// maxLoggedBodyBytes caps how much of an error response body gets logged.
const maxLoggedBodyBytes = 500

// Client calls F5 AI Guardrails' hosted Scan API to classify and redact chat text.
// It implements guard.Scanner.
type Client struct {
	baseURL    string
	token      string
	project    string
	httpClient *http.Client
}

// New returns a Client that calls F5's Scan API at baseURL, authenticating with token
// and scoping scans to project. Each Scan call is bounded by timeout.
func New(baseURL, token, project string, timeout time.Duration) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		project: project,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: otelhttp.NewTransport(http.DefaultTransport),
		},
	}
}

// scanRequest is the JSON body sent to F5's Scan API.
type scanRequest struct {
	Input         string `json:"input"`
	Project       string `json:"project"`
	ScanDirection string `json:"scanDirection"`
	FlagOnly      bool   `json:"flagOnly"`
	Verbose       bool   `json:"verbose"`
}

// scannerResult is one scanner's contribution to a scan response.
type scannerResult struct {
	ScannerName string `json:"scannerName"`
	ScannerID   string `json:"scannerId"`
	Outcome     string `json:"outcome"`
}

// scanResponse is the JSON body returned by F5's Scan API.
type scanResponse struct {
	Result struct {
		Outcome        string          `json:"outcome"`
		ScannerResults []scannerResult `json:"scannerResults"`
	} `json:"result"`
	RedactedInput string `json:"redactedInput"`
}

// Scan sends text to F5's Scan API for the given direction ("request" or "response")
// and returns the resulting guard.ScanResult. It returns an error if the request
// cannot be built or sent, the response status is not 2xx, or the response body
// cannot be decoded.
func (c *Client) Scan(ctx context.Context, text, direction string) (guard.ScanResult, error) {
	reqBody, err := json.Marshal(scanRequest{
		Input:         text,
		Project:       c.project,
		ScanDirection: direction,
		FlagOnly:      false,
		Verbose:       true,
	})
	if err != nil {
		return guard.ScanResult{}, fmt.Errorf("marshal scan request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+scanPath, bytes.NewReader(reqBody))
	if err != nil {
		return guard.ScanResult{}, fmt.Errorf("build scan request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		log.Printf("f5client: scan call failed: %v", err)
		return guard.ScanResult{}, &guard.ScanError{Kind: transportErrorKind(err), Err: fmt.Errorf("call F5 scan API: %w", err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("f5client: scan API returned status %d, body: %s", resp.StatusCode, truncatedBody(resp.Body))
		return guard.ScanResult{}, &guard.ScanError{Kind: guard.ScanErrorVendorHTTP, Err: fmt.Errorf("F5 scan API returned status %d", resp.StatusCode)}
	}

	var parsed scanResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		log.Printf("f5client: decode scan response failed: %v", err)
		return guard.ScanResult{}, &guard.ScanError{Kind: guard.ScanErrorVendorInvalidResponse, Err: fmt.Errorf("decode scan response: %w", err)}
	}

	// Fail closed: an outcome this client does not recognise, or a redaction without its text, must never pass.
	switch outcome := parsed.Result.Outcome; {
	case !guard.IsKnownOutcome(outcome):
		log.Printf("f5client: unrecognised scan outcome %q for direction %q", outcome, direction)
		return guard.ScanResult{}, &guard.ScanError{
			Kind: guard.ScanErrorVendorInvalidResponse,
			Err:  fmt.Errorf("unrecognised scan outcome %q", outcome),
		}
	case guard.IsRedactedOutcome(outcome) && parsed.RedactedInput == "":
		log.Printf("f5client: redacted outcome without redactedInput for direction %q", direction)
		return guard.ScanResult{}, &guard.ScanError{
			Kind: guard.ScanErrorVendorInvalidResponse,
			Err:  errors.New("redacted outcome without redactedInput"),
		}
	}

	findings := failedScannerNames(parsed.Result.ScannerResults)
	reason := defaultReason
	if len(findings) > 0 {
		reason = strings.Join(findings, ", ")
	}

	return guard.ScanResult{
		Outcome:       parsed.Result.Outcome,
		RedactedInput: parsed.RedactedInput,
		Reason:        reason,
		Findings:      findings,
	}, nil
}

// transportErrorKind classifies an http.Client.Do error as a timeout, a caller cancellation (agentgateway gave
// up on the webhook call), or an unreachable vendor.
func transportErrorKind(err error) guard.ScanErrorKind {
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return guard.ScanErrorTimeout
	case errors.Is(err, context.Canceled):
		return guard.ScanErrorCanceled
	default:
		return guard.ScanErrorVendorUnreachable
	}
}

// truncatedBody reads up to maxLoggedBodyBytes from r for inclusion in a log
// line, so a large or runaway F5 response body is never dumped in full.
func truncatedBody(r io.Reader) string {
	limited, err := io.ReadAll(io.LimitReader(r, maxLoggedBodyBytes))
	if err != nil {
		return "<unreadable body>"
	}
	return string(limited)
}

// failedScannerNames names each scanner result whose own outcome is "failed"
// (preferring its scannerName, then its scanner ID, then the literal "scanner").
// Scanners that passed are excluded so the names only cover what actually
// triggered. It returns nil when no scanner result failed.
func failedScannerNames(results []scannerResult) []string {
	var names []string
	for _, result := range results {
		if !strings.EqualFold(result.Outcome, "failed") {
			continue
		}
		switch {
		case result.ScannerName != "":
			names = append(names, result.ScannerName)
		case result.ScannerID != "":
			names = append(names, result.ScannerID)
		default:
			names = append(names, "scanner")
		}
	}
	return names
}
