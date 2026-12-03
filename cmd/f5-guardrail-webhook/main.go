// Command f5-guardrail-webhook runs the HTTP adapter that sits behind
// agentgateway's promptGuard webhook and calls F5 AI Guardrails' Scan API.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/day0ops/f5-guardrail-webhook/internal/f5client"
	"github.com/day0ops/f5-guardrail-webhook/internal/server"
	"github.com/day0ops/f5-guardrail-webhook/internal/telemetry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
)

// defaultPort is used when PORT is unset.
const defaultPort = "8000"

// defaultScanTimeout is used when SCAN_TIMEOUT_SECONDS is unset or invalid.
const defaultScanTimeout = 15 * time.Second

// defaultRequestTimeout is used when REQUEST_TIMEOUT_SECONDS is unset or invalid. Shutdown waits this long for
// in-flight evaluations, so with metricsShutdownTimeout it stays inside Kubernetes' default 30s grace period.
const defaultRequestTimeout = 20 * time.Second

// defaultServiceName is the OTel service.name used when OTEL_SERVICE_NAME is unset.
const defaultServiceName = "f5-guardrail-webhook"

// readHeaderTimeout stops a client that never finishes its request headers from holding a connection open.
const readHeaderTimeout = 10 * time.Second

// metricsShutdownTimeout bounds the final metrics flush.
const metricsShutdownTimeout = 5 * time.Second

func main() {
	baseURL := requireEnv("F5_AISEC_URL")
	token := requireEnv("F5_AISEC_TOKEN")
	project := requireEnv("CAI_PROJECT")

	port := os.Getenv("PORT")
	if port == "" {
		port = defaultPort
	}

	timeout := secondsEnv("SCAN_TIMEOUT_SECONDS", defaultScanTimeout)
	requestTimeout := secondsEnv("REQUEST_TIMEOUT_SECONDS", defaultRequestTimeout)
	batchScan := scanModeIsBatch()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mp, shutdownMetrics := setupMetrics(ctx)
	otel.SetMeterProvider(mp)

	recorder, err := telemetry.NewRecorder(mp, "f5")
	if err != nil {
		log.Printf("metrics disabled: %v", err)
		recorder, _ = telemetry.NewRecorder(noop.NewMeterProvider(), "f5")
	}
	recorder.InitEvaluations(ctx, server.KnownEvaluations())

	client := f5client.New(baseURL, token, project, timeout)
	srv := server.New(client, batchScan, recorder, requestTimeout)
	httpServer := &http.Server{Addr: ":" + port, Handler: srv.Routes(), ReadHeaderTimeout: readHeaderTimeout}

	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.ListenAndServe() }()
	log.Printf("f5-guardrail-webhook listening on :%s", port)

	select {
	case err := <-serveErr:
		log.Fatalf("f5-guardrail-webhook: %v", err)
	case <-ctx.Done():
	}

	// In-flight evaluations are bounded by requestTimeout, so waiting that long lets them finish.
	shutdown(httpServer.Shutdown, "http server", requestTimeout)
	shutdown(shutdownMetrics, "metrics", metricsShutdownTimeout)
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("f5-guardrail-webhook: %v", err)
	}
}

// setupMetrics builds the OTel meter provider from the environment. A setup
// failure is logged and yields a no-op provider, never a fatal error.
func setupMetrics(ctx context.Context) (metric.MeterProvider, func(context.Context) error) {
	mp, shutdownMetrics, err := telemetry.NewMeterProvider(ctx, defaultServiceName)
	if err != nil {
		log.Printf("metrics disabled: %v", err)
		return noop.NewMeterProvider(), func(context.Context) error { return nil }
	}
	return mp, shutdownMetrics
}

// shutdown runs fn with a context bounded by timeout and logs any failure.
func shutdown(fn func(context.Context) error, name string, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := fn(ctx); err != nil {
		log.Printf("shutdown %s: %v", name, err)
	}
}

// requireEnv returns the value of the named environment variable, or exits
// with a fatal error naming it if it is unset or empty.
func requireEnv(name string) string {
	value := os.Getenv(name)
	if value == "" {
		log.Fatalf("missing required environment variable %s", name)
	}
	return value
}

// secondsEnv reads the named environment variable as a whole number of seconds,
// falling back to fallback when it is unset, not an integer, or not positive.
func secondsEnv(name string, fallback time.Duration) time.Duration {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}

	seconds, err := strconv.Atoi(raw)
	if err != nil {
		log.Printf("invalid %s %q, falling back to %s: %v", name, raw, fallback, err)
		return fallback
	}
	if seconds <= 0 {
		log.Printf("%s %q must be positive, falling back to %s", name, raw, fallback)
		return fallback
	}

	return time.Duration(seconds) * time.Second
}

// scanModeIsBatch reads SCAN_MODE and reports whether it selects batch
// scanning (SCAN_MODE=batch) rather than gated scanning (SCAN_MODE=gated, the
// default when unset). Unlike secondsEnv, a set-but-invalid value is a fatal
// misconfiguration rather than a silent fallback: SCAN_MODE picks between
// materially different scanning behaviors, so silently defaulting could mask
// a deployment mistake in production.
func scanModeIsBatch() bool {
	raw := os.Getenv("SCAN_MODE")
	switch strings.ToLower(raw) {
	case "", "gated":
		return false
	case "batch":
		return true
	}

	log.Fatalf("invalid SCAN_MODE %q: must be %q or %q", raw, "gated", "batch")
	return false
}
