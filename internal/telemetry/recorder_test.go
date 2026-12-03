package telemetry

import (
	"context"
	"slices"
	"testing"
	"time"

	promclient "github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func newTestRecorder(t *testing.T) (*Recorder, *sdkmetric.ManualReader) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	rec, err := NewRecorder(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)), "f5")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	return rec, reader
}

func collect(t *testing.T, reader *sdkmetric.ManualReader, name string) metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == name {
				return m
			}
		}
	}
	t.Fatalf("metric %q not collected", name)
	return metricdata.Metrics{}
}

func sumPoints(t *testing.T, m metricdata.Metrics) []metricdata.DataPoint[int64] {
	t.Helper()
	sum, ok := m.Data.(metricdata.Sum[int64])
	if !ok {
		t.Fatalf("%s data = %T, want metricdata.Sum[int64]", m.Name, m.Data)
	}
	return sum.DataPoints
}

func histogramPoints(t *testing.T, m metricdata.Metrics) []metricdata.HistogramDataPoint[float64] {
	t.Helper()
	hist, ok := m.Data.(metricdata.Histogram[float64])
	if !ok {
		t.Fatalf("%s data = %T, want metricdata.Histogram[float64]", m.Name, m.Data)
	}
	return hist.DataPoints
}

func TestRecorder_EvaluationAttributes(t *testing.T) {
	rec, reader := newTestRecorder(t)
	rec.RecordEvaluation(context.Background(), Evaluation{Target: TargetLLMInput, Decision: DecisionDeny, Duration: 200 * time.Millisecond})

	m := collect(t, reader, "guardrail.evaluations")
	if m.Unit != "{evaluation}" {
		t.Fatalf("unit = %q, want {evaluation}", m.Unit)
	}
	points := sumPoints(t, m)
	if len(points) != 1 || points[0].Value != 1 {
		t.Fatalf("points = %+v, want one point with value 1", points)
	}
	want := attribute.NewSet(
		attribute.String("guardrail.provider.name", "f5"),
		attribute.String("guardrail.target.type", "llm_input"),
		attribute.String("guardrail.decision.type", "deny"),
	)
	if !points[0].Attributes.Equals(&want) {
		t.Fatalf("attributes = %v, want %v", points[0].Attributes.ToSlice(), want.ToSlice())
	}
}

func TestRecorder_ErrorTypeOnlyWhenSet(t *testing.T) {
	rec, reader := newTestRecorder(t)
	rec.RecordEvaluation(context.Background(), Evaluation{Target: TargetLLMInput, Decision: DecisionDeny, ErrorType: "timeout", Duration: time.Second})

	evals := sumPoints(t, collect(t, reader, "guardrail.evaluations"))
	if got, ok := evals[0].Attributes.Value("error.type"); !ok || got.AsString() != "timeout" {
		t.Fatalf("evaluations error.type = %v (present %v), want timeout", got.AsString(), ok)
	}
	durations := histogramPoints(t, collect(t, reader, "guardrail.evaluation.duration"))
	if _, ok := durations[0].Attributes.Value("error.type"); ok {
		t.Fatalf("duration point carries error.type, want absent")
	}
}

func TestRecorder_FindingsPerCategory(t *testing.T) {
	rec, reader := newTestRecorder(t)
	rec.RecordEvaluation(context.Background(), Evaluation{Target: TargetLLMOutput, Decision: DecisionModify, Findings: []string{"AIDA_NRIC", "Jailbreak"}})

	points := sumPoints(t, collect(t, reader, "guardrail.findings"))
	if len(points) != 2 {
		t.Fatalf("got %d findings points, want 2", len(points))
	}
	var categories []string
	for _, p := range points {
		if p.Value != 1 {
			t.Fatalf("finding value = %d, want 1", p.Value)
		}
		if p.Attributes.Len() != 3 {
			t.Fatalf("finding attributes = %v, want provider, target, category", p.Attributes.ToSlice())
		}
		if v, _ := p.Attributes.Value("guardrail.provider.name"); v.AsString() != "f5" {
			t.Fatalf("provider = %q, want f5", v.AsString())
		}
		if v, _ := p.Attributes.Value("guardrail.target.type"); v.AsString() != "llm_output" {
			t.Fatalf("target = %q, want llm_output", v.AsString())
		}
		v, _ := p.Attributes.Value("guardrail.risk.category")
		categories = append(categories, v.AsString())
	}
	slices.Sort(categories)
	if !slices.Equal(categories, []string{"AIDA_NRIC", "Jailbreak"}) {
		t.Fatalf("categories = %v, want [AIDA_NRIC Jailbreak]", categories)
	}
}

func TestRecorder_DurationBuckets(t *testing.T) {
	rec, reader := newTestRecorder(t)
	rec.RecordEvaluation(context.Background(), Evaluation{Target: TargetLLMInput, Decision: DecisionAllow, Duration: 200 * time.Millisecond})

	m := collect(t, reader, "guardrail.evaluation.duration")
	if m.Unit != "s" {
		t.Fatalf("unit = %q, want s", m.Unit)
	}
	points := histogramPoints(t, m)
	if len(points) != 1 {
		t.Fatalf("got %d histogram points, want 1", len(points))
	}
	wantBounds := []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15, 20, 30}
	if !slices.Equal(points[0].Bounds, wantBounds) {
		t.Fatalf("bounds = %v, want %v", points[0].Bounds, wantBounds)
	}
	if points[0].Sum != 0.2 {
		t.Fatalf("sum = %v, want 0.2", points[0].Sum)
	}
}

func TestRecorder_PrometheusNames(t *testing.T) {
	reg := promclient.NewRegistry()
	exporter, err := prometheus.New(prometheus.WithRegisterer(reg))
	if err != nil {
		t.Fatalf("prometheus.New: %v", err)
	}
	rec, err := NewRecorder(sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter)), "f5")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	rec.RecordEvaluation(context.Background(), Evaluation{Target: TargetLLMInput, Decision: DecisionDeny, Duration: 50 * time.Millisecond, Findings: []string{"Jailbreak"}})

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	names := map[string]bool{}
	providerLabeled := false
	for _, f := range families {
		names[f.GetName()] = true
		if f.GetName() != "guardrail_evaluations_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "guardrail_provider_name" && l.GetValue() == "f5" {
					providerLabeled = true
				}
			}
		}
	}
	for _, want := range []string{"guardrail_evaluations_total", "guardrail_findings_total", "guardrail_evaluation_duration_seconds"} {
		if !names[want] {
			t.Fatalf("family %q missing; got %v", want, names)
		}
	}
	if !providerLabeled {
		t.Fatalf("guardrail_evaluations_total has no guardrail_provider_name=\"f5\" label")
	}
}

func TestRecorder_InitEvaluationsCreatesZeroSeries(t *testing.T) {
	rec, reader := newTestRecorder(t)
	rec.InitEvaluations(context.Background(), []Evaluation{
		{Target: TargetLLMInput, Decision: DecisionDeny},
		{Target: TargetLLMInput, Decision: DecisionDeny, ErrorType: "timeout"},
	})

	points := sumPoints(t, collect(t, reader, "guardrail.evaluations"))
	if len(points) != 2 {
		t.Fatalf("got %d points, want 2: %+v", len(points), points)
	}
	for _, p := range points {
		if p.Value != 0 {
			t.Fatalf("point %v value = %d, want 0", p.Attributes.ToSlice(), p.Value)
		}
	}

	rec.RecordEvaluation(context.Background(), Evaluation{Target: TargetLLMInput, Decision: DecisionDeny})
	for _, p := range sumPoints(t, collect(t, reader, "guardrail.evaluations")) {
		_, hasError := p.Attributes.Value("error.type")
		if want := map[bool]int64{false: 1, true: 0}[hasError]; p.Value != want {
			t.Fatalf("point %v value = %d, want %d", p.Attributes.ToSlice(), p.Value, want)
		}
	}
}
