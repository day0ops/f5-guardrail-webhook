package telemetry

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/metric/noop"
)

func TestNewMeterProvider_UnsetIsNoop(t *testing.T) {
	t.Setenv("OTEL_METRICS_EXPORTER", "")
	assertNoop(t)
}

func TestNewMeterProvider_NoneIsNoop(t *testing.T) {
	t.Setenv("OTEL_METRICS_EXPORTER", "none")
	assertNoop(t)
}

func assertNoop(t *testing.T) {
	t.Helper()
	mp, shutdown, err := NewMeterProvider(context.Background(), "f5-guardrail-webhook")
	if err != nil {
		t.Fatalf("NewMeterProvider: %v", err)
	}
	if _, ok := mp.(noop.MeterProvider); !ok {
		t.Fatalf("provider = %T, want noop.MeterProvider", mp)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestNewMeterProvider_UnknownExporterReturnsError(t *testing.T) {
	t.Setenv("OTEL_METRICS_EXPORTER", "bogus")
	if _, _, err := NewMeterProvider(context.Background(), "f5-guardrail-webhook"); err == nil {
		t.Fatalf("NewMeterProvider with bogus exporter returned nil error")
	}
}

func TestNewMeterProvider_PrometheusServesMetrics(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()

	t.Setenv("OTEL_METRICS_EXPORTER", "prometheus")
	t.Setenv("OTEL_EXPORTER_PROMETHEUS_HOST", "127.0.0.1")
	t.Setenv("OTEL_EXPORTER_PROMETHEUS_PORT", port)

	mp, shutdown, err := NewMeterProvider(context.Background(), "f5-guardrail-webhook")
	if err != nil {
		t.Fatalf("NewMeterProvider: %v", err)
	}
	defer shutdown(context.Background())

	rec, err := NewRecorder(mp, "f5")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	rec.RecordEvaluation(context.Background(), Evaluation{Target: TargetLLMInput, Decision: DecisionAllow})

	resp, err := http.Get("http://127.0.0.1:" + port + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !strings.Contains(string(body), "guardrail_evaluations_total") {
		t.Fatalf("/metrics body lacks guardrail_evaluations_total:\n%s", body)
	}
}

func TestNewMeterProvider_MalformedResourceAttributesKeepMetrics(t *testing.T) {
	t.Setenv("OTEL_METRICS_EXPORTER", "console")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "team=agw,malformed")

	mp, shutdown, err := NewMeterProvider(context.Background(), "f5-guardrail-webhook")
	if err != nil {
		t.Fatalf("NewMeterProvider: %v", err)
	}
	defer shutdown(context.Background())
	if _, ok := mp.(noop.MeterProvider); ok {
		t.Fatalf("provider is noop, want a real provider despite one malformed resource attribute")
	}
}

func TestNewResource_ServiceNamePrecedence(t *testing.T) {
	tests := []struct {
		name string
		env  string
		want string
	}{
		{"default when unset", "", "f5-guardrail-webhook"},
		{"OTEL_SERVICE_NAME overrides default", "custom-webhook", "custom-webhook"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OTEL_SERVICE_NAME", tt.env)
			res, err := newResource(context.Background(), "f5-guardrail-webhook")
			if err != nil {
				t.Fatalf("newResource: %v", err)
			}
			got, ok := res.Set().Value("service.name")
			if !ok || got.AsString() != tt.want {
				t.Fatalf("service.name = %q (present %v), want %q", got.AsString(), ok, tt.want)
			}
		})
	}
}
