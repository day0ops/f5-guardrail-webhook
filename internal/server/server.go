// Package server implements the HTTP webhook contract agentgateway's
// promptGuard expects: GET /healthz, POST /request, POST /response, plus
// POST /response/stream for streamed responses. It scans chat bodies through a
// guard.Scanner and turns the result into a guard.ActionResponse that tells
// agentgateway whether to pass, mask, or reject the traffic.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/day0ops/f5-guardrail-webhook/internal/guard"
	"github.com/day0ops/f5-guardrail-webhook/internal/telemetry"
)

// Severity ranks for combining several scanned messages/choices into one
// overall outcome: a block ranks above a redaction-driven mask, which ranks
// above a clean pass. The combining loops use this so their final logged
// outcome (and, for /response, the mask reason) reflects the most severe
// thing seen across every message/choice scanned, not whichever one happened
// to be scanned last.
const (
	severityClean = iota
	severityMasked
	severityBlocked
)

// EvaluationRecorder records one guardrail evaluation per webhook decision.
type EvaluationRecorder interface {
	RecordEvaluation(ctx context.Context, e telemetry.Evaluation)
}

// Server wires a guard.Scanner into agentgateway's promptGuard webhook
// contract. It is decoupled from any concrete scanner implementation.
type Server struct {
	scanner        guard.Scanner
	batchScan      bool
	recorder       EvaluationRecorder
	requestTimeout time.Duration
}

// outcomeSummary is one webhook decision plus what the caller logs and records
// about it: the most severe scan outcome ("n/a" when no scan ran or a scan
// call failed), the scan/mask counts, the deduplicated findings across every
// scan made, and the error.type of a failed scan call.
type outcomeSummary struct {
	decision  guard.ActionResponse
	outcome   string
	scanned   int
	masked    int
	findings  []string
	errorType string
}

// addFindings appends each finding not already present, keeping first-seen order.
func (o *outcomeSummary) addFindings(findings []string) {
	for _, f := range findings {
		if !slices.Contains(o.findings, f) {
			o.findings = append(o.findings, f)
		}
	}
}

// New returns a Server that scans request and response bodies using scanner
// and records one evaluation per /request, /response or /response/stream
// decision to recorder.
//
// By default (batchScan false, SCAN_MODE=gated), a multi-message conversation
// is first gated by one scan of the whole joined blob to decide block/no-block
// with full cross-turn context, then every message/choice is scanned and
// decided on individually so a mask only ever rewrites the one message/choice
// that needs it; a single-message body has no cross-message context to
// protect, so it skips the gate and goes straight to that per-message scan.
// When batchScan is true (SCAN_MODE=batch), each direction's whole
// conversation is joined into one blob and scanned in a single call instead,
// with no gate and no per-message follow-up - cheaper, but a mask can only
// overwrite one whole message, so it is only safe for single-turn prompts.
//
// requestTimeout bounds each whole /request, /response or /response/stream
// evaluation across all of its scan calls; a scan cut off by it fails closed as a timeout. Zero means
// no bound beyond each scan call's own timeout.
func New(scanner guard.Scanner, batchScan bool, recorder EvaluationRecorder, requestTimeout time.Duration) *Server {
	return &Server{scanner: scanner, batchScan: batchScan, recorder: recorder, requestTimeout: requestTimeout}
}

// evaluationContext returns ctx bounded by the server's request timeout, if one is set.
func (s *Server) evaluationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if s.requestTimeout <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, s.requestTimeout)
}

// Routes returns the HTTP handler exposing the webhook's healthz, request,
// response and streamed response endpoints.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.HandleFunc("POST /request", s.handleRequest)
	mux.HandleFunc("POST /response", s.handleResponse)
	mux.HandleFunc("POST /response/stream", s.handleStreamResponse)
	return mux
}

// handleHealthz reports that the server is up.
func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]string{"status": "ok"})
}

// requestEnvelope is the JSON envelope agentgateway posts to /request.
type requestEnvelope struct {
	Body guard.ChatRequestBody `json:"body"`
}

// handleRequest scans a chat request's prompt text and writes the resulting
// pass/mask/reject action. The transport-level HTTP status is always 200;
// the semantic decision lives only in the JSON action body, since agentgateway
// reads the decision from there rather than from the HTTP status.
func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var envelope requestEnvelope
	if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
		log.Printf("server: invalid /request body: %v", err)
		decision := rejectAction(http.StatusBadRequest, "invalid request body")
		logDecision("request", "n/a", "reject", 0, 0)
		s.record(r.Context(), telemetry.TargetLLMInput, start, outcomeSummary{decision: decision, errorType: telemetry.ErrorInvalidRequest})
		writeJSON(w, decision)
		return
	}

	decideFn := s.decideRequestGated
	if s.batchScan {
		decideFn = s.decideRequestBatch
	}
	ctx, cancel := s.evaluationContext(r.Context())
	defer cancel()
	summary := decideFn(ctx, envelope.Body)

	logDecision("request", summary.outcome, actionKind(summary.decision.Action), summary.scanned, summary.masked)
	s.record(r.Context(), telemetry.TargetLLMInput, start, summary)
	writeJSON(w, summary.decision)
}

// decideRequestBatch joins the whole request body into one prompt and scans
// it in a single call, the opt-in SCAN_MODE=batch behavior.
func (s *Server) decideRequestBatch(ctx context.Context, body guard.ChatRequestBody) outcomeSummary {
	if !hasText(guard.PromptText(body)) {
		return outcomeSummary{decision: passAction(), outcome: "n/a"}
	}
	scanResult, err := s.scanner.Scan(ctx, guard.PromptText(body), "request")
	if err != nil {
		return requestScanFailed(err, 1, nil)
	}

	summary := outcomeSummary{decision: guard.DecideRequest(body, scanResult), outcome: scanResult.Outcome, scanned: 1}
	summary.addFindings(scanResult.Findings)
	if actionKind(summary.decision.Action) == "mask" {
		summary.masked = 1 // a batch mask only ever overwrites the last user message.
	}
	return summary
}

// requestScanFailed is the fail-closed reject for a request scan call that
// errored, keeping the findings of the scans that succeeded before it.
func requestScanFailed(err error, scanned int, findings []string) outcomeSummary {
	log.Printf("server: request scan failed: %v", err)
	reason := fmt.Sprintf("F5 AI Guardrails request scan failed (%s)", guard.ScanErrorType(err))
	return outcomeSummary{
		decision:  rejectAction(http.StatusServiceUnavailable, reason),
		outcome:   "n/a",
		scanned:   scanned,
		findings:  findings,
		errorType: guard.ScanErrorType(err),
	}
}

// decideRequestGated implements the default scanning mode. A single-message
// body has no cross-message context to protect, so it goes straight to the
// per-message loop (decideRequestPerMessage), costing exactly what it always
// did. A multi-message body is first gated by one scan of the whole joined
// conversation, purely to decide block/no-block with full context: a gate
// scan failure rejects, and a gate block rejects immediately on the full
// body - zero per-message calls spent. Otherwise, the gate's own
// RedactedInput (if any) is discarded and the per-message loop runs exactly
// as it would have without a gate, so it can still independently reject or
// mask individual messages (defense in depth). If the gate asked for a
// redaction the per-message scans did not reproduce (see
// redactionMissedPerMessage), the content spans messages and the request is
// rejected instead.
func (s *Server) decideRequestGated(ctx context.Context, body guard.ChatRequestBody) outcomeSummary {
	if len(body.Messages) <= 1 || !hasText(guard.PromptText(body)) {
		return s.decideRequestPerMessage(ctx, body)
	}

	gateResult, err := s.scanner.Scan(ctx, guard.PromptText(body), "request")
	if err != nil {
		return requestScanFailed(err, 1, nil)
	}
	gate := outcomeSummary{scanned: 1}
	gate.addFindings(gateResult.Findings)
	if guard.IsBlockedOutcome(gateResult.Outcome) {
		gate.decision = guard.DecideRequest(body, gateResult)
		gate.outcome = gateResult.Outcome
		return gate
	}

	summary := s.decideRequestPerMessage(ctx, body)
	missed := actionKind(summary.decision.Action) != "reject" && redactionMissedPerMessage(gateResult, summary)
	gate.addFindings(summary.findings)
	summary.findings = gate.findings
	summary.scanned++
	if missed {
		summary.decision = rejectAction(http.StatusForbidden, crossMessageReason(gateResult))
		summary.outcome = gateResult.Outcome
		summary.masked = 0
	}
	return summary
}

// redactionMissedPerMessage reports whether the gate asked for a redaction that the per-message scans did not
// reproduce: nothing was masked, or the gate named a scanner no single message triggered. That means the content
// only appears across messages, so per-message masking cannot rewrite it and the decision must fail closed.
func redactionMissedPerMessage(gate guard.ScanResult, perMessage outcomeSummary) bool {
	if !guard.IsRedactedOutcome(gate.Outcome) {
		return false
	}
	if perMessage.masked == 0 {
		return true
	}
	return slices.ContainsFunc(gate.Findings, func(f string) bool { return !slices.Contains(perMessage.findings, f) })
}

// crossMessageReason is the reason for failing closed on a redaction that spans messages or choices.
func crossMessageReason(gate guard.ScanResult) string {
	return fmt.Sprintf("Blocked by F5 AI Guardrails: %s (content spans messages)", gate.Reason)
}

// decideRequestPerMessage scans each message in body individually and
// combines the per-message decisions into one overall action: it rejects
// immediately on the first blocked message (stopping without scanning the
// rest), or masks only the messages that needed redaction while leaving the
// others untouched. Messages with no text are left as-is and not scanned. Its
// outcome is the most severe one seen across the messages actually scanned
// ("n/a" when nothing was scanned).
func (s *Server) decideRequestPerMessage(ctx context.Context, body guard.ChatRequestBody) outcomeSummary {
	if len(body.Messages) == 0 {
		return outcomeSummary{decision: passAction(), outcome: "n/a"}
	}

	messages := make([]guard.ChatMessage, len(body.Messages))
	copy(messages, body.Messages)

	summary := outcomeSummary{outcome: "n/a"}
	severity := -1

	for i, msg := range body.Messages {
		if !hasText(msg.Content) {
			continue
		}
		summary.scanned++
		scanResult, err := s.scanner.Scan(ctx, msg.Content, "request")
		if err != nil {
			return requestScanFailed(err, summary.scanned, summary.findings)
		}
		summary.addFindings(scanResult.Findings)

		singleBody := guard.ChatRequestBody{Messages: []guard.ChatMessage{msg}}
		decision := guard.DecideRequest(singleBody, scanResult)
		if decision.Action.StatusCode != 0 {
			// masked=0: this rejects, so nothing in this response was masked.
			summary.decision = decision
			summary.outcome = scanResult.Outcome
			summary.masked = 0
			return summary
		}

		masked := false
		if content, m := singleRequestMaskedContent(decision); m {
			messages[i].Content = content
			summary.masked++
			masked = true
		}
		if level := severityLevel(scanResult.Outcome, masked); level > severity {
			severity = level
			summary.outcome = scanResult.Outcome
		}
	}

	if summary.masked == 0 {
		summary.decision = passAction()
		return summary
	}
	summary.decision = guard.ActionResponse{
		Action: guard.Action{
			Body:   guard.ChatRequestBody{Messages: messages},
			Reason: "Redacted by F5 AI Guardrails",
		},
	}
	return summary
}

// singleRequestMaskedContent extracts the redacted content of a per-message
// mask decision's single-message body, reporting false if decision carries no
// mask (a pass, or a reject already handled by the caller).
func singleRequestMaskedContent(decision guard.ActionResponse) (string, bool) {
	maskedBody, ok := decision.Action.Body.(guard.ChatRequestBody)
	if !ok || len(maskedBody.Messages) == 0 {
		return "", false
	}
	return maskedBody.Messages[0].Content, true
}

// responseEnvelope is the JSON envelope agentgateway posts to /response and
// /response/stream.
type responseEnvelope struct {
	Body guard.ChatResponseBody `json:"body"`
}

// handleResponse scans a chat response's text and writes the resulting
// pass/mask action. Unlike /request, this path never rejects with a
// status_code: a response has already been generated upstream, so a
// malformed body or a scan failure masks the response content instead of
// rejecting it, meaning neither can surface as a raw 5xx to agentgateway.
func (s *Server) handleResponse(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	summary := s.decideResponse(r)

	logDecision("response", summary.outcome, actionKind(summary.decision.Action), summary.scanned, summary.masked)
	s.record(r.Context(), telemetry.TargetLLMOutput, start, summary)
	writeJSON(w, summary.decision)
}

// handleStreamResponse scans one window of a streamed chat response, as
// agentgateway sends it with promptGuard streaming enabled. agentgateway does
// not apply a mask to streamed content, so this path rejects anything that is
// not cleared (see streamDecision), which makes agentgateway end the stream
// with a guardrail_blocked event instead of passing the content through.
func (s *Server) handleStreamResponse(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	summary := streamDecision(s.decideResponse(r))

	logDecision("response_stream", summary.outcome, actionKind(summary.decision.Action), summary.scanned, summary.masked)
	s.record(r.Context(), telemetry.TargetLLMOutput, start, summary)
	writeJSON(w, summary.decision)
}

// decideResponse decodes a response envelope from r and makes the /response
// decision for it: a malformed body masks every choice to empty, and anything
// else goes through the configured scan mode.
func (s *Server) decideResponse(r *http.Request) outcomeSummary {
	var envelope responseEnvelope
	if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
		log.Printf("server: invalid %s body: %v", r.URL.Path, err)
		return outcomeSummary{
			decision:  maskAction(envelope.Body, "invalid response body"),
			outcome:   "n/a",
			errorType: telemetry.ErrorInvalidRequest,
		}
	}

	decideFn := s.decideResponseGated
	if s.batchScan {
		decideFn = s.decideResponseBatch
	}
	ctx, cancel := s.evaluationContext(r.Context())
	defer cancel()
	return decideFn(ctx, envelope.Body)
}

// streamDecision turns a /response decision into one agentgateway can apply to
// a stream, where a mask would be dropped and the content passed through. A
// pass stays a pass and every mask becomes a reject: 400 for a malformed body,
// 503 for a failed scan, and 403 for a block or a redaction. Nothing is
// rewritten, so the masked count drops to 0.
func streamDecision(summary outcomeSummary) outcomeSummary {
	if actionKind(summary.decision.Action) != "mask" {
		return summary
	}
	status, reason := http.StatusForbidden, summary.decision.Action.Reason
	switch {
	case summary.errorType == telemetry.ErrorInvalidRequest:
		status = http.StatusBadRequest
	case summary.errorType != "":
		status = http.StatusServiceUnavailable
	case !guard.IsBlockedOutcome(summary.outcome):
		reason = "Blocked by F5 AI Guardrails: streamed response needs redaction"
	}
	summary.decision = rejectAction(status, reason)
	summary.masked = 0
	return summary
}

// decideResponseBatch joins the whole response body into one blob and scans
// it in a single call, the opt-in SCAN_MODE=batch behavior.
func (s *Server) decideResponseBatch(ctx context.Context, body guard.ChatResponseBody) outcomeSummary {
	if !hasText(guard.ResponseText(body)) {
		return outcomeSummary{decision: passAction(), outcome: "n/a"}
	}
	scanResult, err := s.scanner.Scan(ctx, guard.ResponseText(body), "response")
	if err != nil {
		return responseScanFailed(body, err, 1, nil)
	}

	summary := outcomeSummary{decision: guard.DecideResponse(body, scanResult), outcome: scanResult.Outcome, scanned: 1}
	summary.addFindings(scanResult.Findings)
	if actionKind(summary.decision.Action) == "mask" {
		summary.masked = len(body.Choices) // a batch mask always overwrites every choice.
	}
	return summary
}

// responseScanFailed is the fail-closed mask of every choice in body for a
// response scan call that errored, keeping the findings of the scans that
// succeeded before it.
func responseScanFailed(body guard.ChatResponseBody, err error, scanned int, findings []string) outcomeSummary {
	log.Printf("server: response scan failed: %v", err)
	reason := fmt.Sprintf("F5 AI Guardrails response scan failed (%s)", guard.ScanErrorType(err))
	return outcomeSummary{
		decision:  maskAction(body, reason),
		outcome:   "n/a",
		scanned:   scanned,
		masked:    len(body.Choices),
		findings:  findings,
		errorType: guard.ScanErrorType(err),
	}
}

// decideResponseGated mirrors decideRequestGated for the response direction.
// A single-choice body skips the gate and goes straight to the per-choice
// loop (decideResponsePerMessage). A multi-choice body is first gated by one
// scan of the whole joined response, purely to decide block/no-block with
// full context. Unlike the request direction, a gate scan failure or a gate
// block never rejects: a scan failure masks (fail-closed, matching every
// other response-side scan failure), and a gate block masks the whole
// response to empty via guard.DecideResponse, matching old batch mode's
// mask-on-block behavior and preserving the existing request/response
// asymmetry (response never rejects). Otherwise, the gate's own
// RedactedInput (if any) is discarded and the per-choice loop runs exactly
// as it would have without a gate (defense in depth). If the gate asked for a
// redaction the per-choice scans did not reproduce, every choice is masked to
// empty instead.
func (s *Server) decideResponseGated(ctx context.Context, body guard.ChatResponseBody) outcomeSummary {
	if len(body.Choices) <= 1 || !hasText(guard.ResponseText(body)) {
		return s.decideResponsePerMessage(ctx, body)
	}

	gateResult, err := s.scanner.Scan(ctx, guard.ResponseText(body), "response")
	if err != nil {
		return responseScanFailed(body, err, 1, nil)
	}
	gate := outcomeSummary{scanned: 1}
	gate.addFindings(gateResult.Findings)
	if guard.IsBlockedOutcome(gateResult.Outcome) {
		gate.decision = guard.DecideResponse(body, gateResult)
		gate.outcome = gateResult.Outcome
		gate.masked = len(body.Choices)
		return gate
	}

	summary := s.decideResponsePerMessage(ctx, body)
	missed := redactionMissedPerMessage(gateResult, summary)
	gate.addFindings(summary.findings)
	summary.findings = gate.findings
	summary.scanned++
	if missed {
		summary.decision = maskAction(body, crossMessageReason(gateResult))
		summary.outcome = gateResult.Outcome
		summary.masked = len(body.Choices)
	}
	return summary
}

// decideResponsePerMessage scans each choice in body individually and
// combines the per-choice decisions into one overall action: unlike the
// request path it never rejects, so every choice is scanned even after one
// comes back blocked (that choice is simply masked to empty in place). If any
// scan call itself fails, it conservatively masks every choice to empty,
// matching the fail-closed behavior of a whole-body scan failure. The combined
// mask's reason reflects the most severe thing seen across every choice
// scanned: if any choice was blocked, the reason names it ("Blocked by F5 AI
// Guardrails: <reason>", the same format as a rejected request and the gate's
// own block); otherwise, if any choice was merely redacted, the reason is the
// generic "Redacted by F5 AI Guardrails". Choices with no text are left as-is
// and not scanned. Its outcome is that most severe one ("n/a" when nothing was
// scanned, or when a scan call itself failed).
func (s *Server) decideResponsePerMessage(ctx context.Context, body guard.ChatResponseBody) outcomeSummary {
	if len(body.Choices) == 0 {
		return outcomeSummary{decision: passAction(), outcome: "n/a"}
	}

	choices := make([]guard.ChatChoice, len(body.Choices))
	copy(choices, body.Choices)

	summary := outcomeSummary{outcome: "n/a"}
	severity := -1
	// blockedReason only updates on a strict severity increase (see
	// severityLevel below), so when several choices are blocked, this holds
	// the first-encountered one's reason, left-to-right - deterministic, and
	// intentional, not an oversight.
	blockedReason := ""

	for i, choice := range body.Choices {
		if !hasText(choice.Message.Content) {
			continue
		}
		summary.scanned++
		scanResult, err := s.scanner.Scan(ctx, choice.Message.Content, "response")
		if err != nil {
			return responseScanFailed(body, err, summary.scanned, summary.findings)
		}
		summary.addFindings(scanResult.Findings)

		singleBody := guard.ChatResponseBody{Choices: []guard.ChatChoice{choice}}
		decision := guard.DecideResponse(singleBody, scanResult)
		masked := false
		if content, m := singleResponseMaskedContent(decision); m {
			choices[i].Message.Content = content
			summary.masked++
			masked = true
		}

		if level := severityLevel(scanResult.Outcome, masked); level > severity {
			severity = level
			summary.outcome = scanResult.Outcome
			if guard.IsBlockedOutcome(scanResult.Outcome) {
				blockedReason = scanResult.Reason
			}
		}
	}

	if summary.masked == 0 {
		summary.decision = passAction()
		return summary
	}

	reason := "Redacted by F5 AI Guardrails"
	if severity == severityBlocked {
		reason = fmt.Sprintf("Blocked by F5 AI Guardrails: %s", blockedReason)
	}
	summary.decision = guard.ActionResponse{
		Action: guard.Action{
			Body:   guard.ChatResponseBody{Choices: choices},
			Reason: reason,
		},
	}
	return summary
}

// severityLevel ranks one scanned message/choice for combining several scans
// into one overall outcome: a block ranks above a redaction-driven mask,
// which ranks above a clean pass.
func severityLevel(outcome string, masked bool) int {
	switch {
	case guard.IsBlockedOutcome(outcome):
		return severityBlocked
	case masked:
		return severityMasked
	default:
		return severityClean
	}
}

// singleResponseMaskedContent extracts the masked content of a per-choice
// mask decision's single-choice body, reporting false if decision carries no
// mask (a pass).
func singleResponseMaskedContent(decision guard.ActionResponse) (string, bool) {
	maskedBody, ok := decision.Action.Body.(guard.ChatResponseBody)
	if !ok || len(maskedBody.Choices) == 0 {
		return "", false
	}
	return maskedBody.Choices[0].Message.Content, true
}

// passAction builds a pass ActionResponse: no body, reason "cleared". Mirrors
// guard.DecideRequest/guard.DecideResponse's own pass action, since combining
// per-message decisions still needs a pass result when none of them mask or
// reject, but has no single guard call left to produce one.
func passAction() guard.ActionResponse {
	return guard.ActionResponse{
		Action: guard.Action{
			Reason: "cleared",
		},
	}
}

// rejectAction builds a reject ActionResponse carrying the same text as both
// the body and the reason.
func rejectAction(statusCode int, message string) guard.ActionResponse {
	return guard.ActionResponse{
		Action: guard.Action{
			Body:       message,
			StatusCode: statusCode,
			Reason:     message,
		},
	}
}

// maskAction builds a mask ActionResponse that replaces every choice's
// content in body, carrying no status_code since /response never rejects.
func maskAction(body guard.ChatResponseBody, reason string) guard.ActionResponse {
	return guard.ActionResponse{
		Action: guard.Action{
			Body:   guard.ReplaceAllChoiceContent(body, ""),
			Reason: reason,
		},
	}
}

// logDecision logs exactly one line per webhook decision: the direction
// ("request", "response" or "response_stream"), the most severe scan outcome
// seen ("n/a" when no scan ran), the resulting action kind, and how many scan
// calls it took to reach it and how many messages/choices ended up masked. It
// never logs message content or secrets.
func logDecision(direction, outcome, kind string, scanned, masked int) {
	log.Printf("server: direction=%s outcome=%q action=%s scanned=%d masked=%d", direction, outcome, kind, scanned, masked)
}

// record emits one evaluation for a finished /request, /response or
// /response/stream decision that started at start.
func (s *Server) record(ctx context.Context, target string, start time.Time, summary outcomeSummary) {
	s.recorder.RecordEvaluation(ctx, telemetry.Evaluation{
		Target:    target,
		Decision:  decisionType(actionKind(summary.decision.Action)),
		ErrorType: summary.errorType,
		Duration:  time.Since(start),
		Findings:  summary.findings,
	})
}

// KnownEvaluations lists every target, decision and error type combination the server records,
// for telemetry.Recorder.InitEvaluations. A failed /request rejects (deny), a failed /response
// masks (modify) and a failed /response/stream rejects (deny), matching requestScanFailed,
// responseScanFailed, streamDecision and the invalid-body paths. Only /response/stream gives
// llm_output a deny series.
func KnownEvaluations() []telemetry.Evaluation {
	targets := []struct {
		name             string
		decisions        []string
		failureDecisions []string
	}{
		{
			name:             telemetry.TargetLLMInput,
			decisions:        []string{telemetry.DecisionAllow, telemetry.DecisionModify, telemetry.DecisionDeny},
			failureDecisions: []string{telemetry.DecisionDeny},
		},
		{
			name:             telemetry.TargetLLMOutput,
			decisions:        []string{telemetry.DecisionAllow, telemetry.DecisionModify, telemetry.DecisionDeny},
			failureDecisions: []string{telemetry.DecisionModify, telemetry.DecisionDeny},
		},
	}
	errorTypes := append(guard.ScanErrorTypes(), telemetry.ErrorInvalidRequest)

	var series []telemetry.Evaluation
	for _, target := range targets {
		for _, decision := range target.decisions {
			series = append(series, telemetry.Evaluation{Target: target.name, Decision: decision})
		}
		for _, decision := range target.failureDecisions {
			for _, errorType := range errorTypes {
				series = append(series, telemetry.Evaluation{
					Target:    target.name,
					Decision:  decision,
					ErrorType: errorType,
				})
			}
		}
	}
	return series
}

// decisionType maps an actionKind to its guardrail.decision.type value.
func decisionType(kind string) string {
	switch kind {
	case "reject":
		return telemetry.DecisionDeny
	case "mask":
		return telemetry.DecisionModify
	default:
		return telemetry.DecisionAllow
	}
}

// actionKind classifies an action as "reject", "mask", or "pass" for logging.
func actionKind(action guard.Action) string {
	switch {
	case action.StatusCode != 0:
		return "reject"
	case action.Body != nil:
		return "mask"
	default:
		return "pass"
	}
}

// writeJSON writes v as a JSON body with HTTP 200. Per the webhook contract,
// this server always answers with transport status 200; any reject or mask
// decision is encoded in the JSON body instead.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

// hasText reports whether s holds anything worth scanning. agentgateway sends "" for tool-call messages and
// non-text content blocks, and F5 has nothing to find in whitespace.
func hasText(s string) bool {
	return strings.TrimSpace(s) != ""
}
