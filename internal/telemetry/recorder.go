package telemetry

import (
	"context"
	"fmt"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Values for the guardrail.target.type attribute.
const (
	TargetLLMInput  = "llm_input"
	TargetLLMOutput = "llm_output"
)

// Values for the guardrail.decision.type attribute.
const (
	DecisionAllow  = "allow"
	DecisionModify = "modify"
	DecisionDeny   = "deny"
)

// ErrorInvalidRequest is the error.type for requests the adapter cannot parse.
const ErrorInvalidRequest = "invalid_request"

const (
	attrProvider     = "guardrail.provider.name"
	attrTarget       = "guardrail.target.type"
	attrDecision     = "guardrail.decision.type"
	attrRiskCategory = "guardrail.risk.category"
	attrErrorType    = "error.type"
)

var durationBuckets = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15, 20, 30}

// Evaluation describes one guardrail decision to record.
type Evaluation struct {
	// Target is TargetLLMInput or TargetLLMOutput.
	Target string
	// Decision is DecisionAllow, DecisionModify or DecisionDeny.
	Decision string
	// ErrorType is set only when the evaluation failed.
	ErrorType string
	// Duration is the wall time of the evaluation.
	Duration time.Duration
	// Findings holds one risk category per triggered scanner, already deduplicated.
	Findings []string
}

// Recorder emits the guardrail evaluation, duration and findings metrics for one provider.
type Recorder struct {
	provider    attribute.KeyValue
	evaluations metric.Int64Counter
	duration    metric.Float64Histogram
	findings    metric.Int64Counter
}

// NewRecorder creates the guardrail instruments on mp, labelling every point with provider.
func NewRecorder(mp metric.MeterProvider, provider string) (*Recorder, error) {
	meter := mp.Meter("github.com/day0ops/f5-guardrail-webhook/internal/telemetry")

	evaluations, err := meter.Int64Counter("guardrail.evaluations",
		metric.WithUnit("{evaluation}"),
		metric.WithDescription("Number of guardrail evaluations."),
	)
	if err != nil {
		return nil, fmt.Errorf("create guardrail.evaluations: %w", err)
	}
	duration, err := meter.Float64Histogram("guardrail.evaluation.duration",
		metric.WithUnit("s"),
		metric.WithDescription("Duration of guardrail evaluations."),
		metric.WithExplicitBucketBoundaries(durationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create guardrail.evaluation.duration: %w", err)
	}
	findings, err := meter.Int64Counter("guardrail.findings",
		metric.WithUnit("{finding}"),
		metric.WithDescription("Number of guardrail findings by risk category."),
	)
	if err != nil {
		return nil, fmt.Errorf("create guardrail.findings: %w", err)
	}

	return &Recorder{
		provider:    attribute.String(attrProvider, provider),
		evaluations: evaluations,
		duration:    duration,
		findings:    findings,
	}, nil
}

// InitEvaluations creates a zero-valued guardrail.evaluations series for each entry's target, decision and
// error type. Prometheus rate() and increase() only see an increment from an earlier sample, so a series
// that first appears at 1 hides that first evaluation. Duration and Findings are ignored.
func (r *Recorder) InitEvaluations(ctx context.Context, series []Evaluation) {
	for _, e := range series {
		r.evaluations.Add(ctx, 0, metric.WithAttributes(r.evaluationAttrs(e)...))
	}
}

// RecordEvaluation records one evaluation, its duration and one finding per entry in e.Findings.
func (r *Recorder) RecordEvaluation(ctx context.Context, e Evaluation) {
	target := attribute.String(attrTarget, e.Target)
	decision := attribute.String(attrDecision, e.Decision)

	r.evaluations.Add(ctx, 1, metric.WithAttributes(r.evaluationAttrs(e)...))
	r.duration.Record(ctx, e.Duration.Seconds(), metric.WithAttributes(r.provider, target, decision))

	for _, category := range e.Findings {
		r.findings.Add(ctx, 1, metric.WithAttributes(r.provider, target, attribute.String(attrRiskCategory, category)))
	}
}

// evaluationAttrs returns the guardrail.evaluations attributes for e, adding error.type only when set.
func (r *Recorder) evaluationAttrs(e Evaluation) []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		r.provider,
		attribute.String(attrTarget, e.Target),
		attribute.String(attrDecision, e.Decision),
	}
	if e.ErrorType != "" {
		attrs = append(attrs, attribute.String(attrErrorType, e.ErrorType))
	}
	return attrs
}
