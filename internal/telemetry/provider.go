// Package telemetry builds the OpenTelemetry meter provider and records guardrail metrics.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
)

// NewMeterProvider returns a meter provider configured from OTEL_METRICS_EXPORTER and its shutdown func.
// An unset or "none" exporter yields a no-op provider. OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES
// override defaultServiceName.
func NewMeterProvider(ctx context.Context, defaultServiceName string) (metric.MeterProvider, func(context.Context) error, error) {
	if os.Getenv("OTEL_METRICS_EXPORTER") == "" {
		return noopProvider()
	}

	reader, err := autoexport.NewMetricReader(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("create metric reader: %w", err)
	}
	if autoexport.IsNoneMetricReader(reader) {
		return noopProvider()
	}

	res, err := newResource(ctx, defaultServiceName)
	if err != nil {
		_ = reader.Shutdown(ctx)
		return nil, nil, err
	}

	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader), sdkmetric.WithResource(res))
	return mp, mp.Shutdown, nil
}

// newResource builds the metrics resource. defaultServiceName comes first so OTEL_SERVICE_NAME and
// OTEL_RESOURCE_ATTRIBUTES (WithFromEnv) override it.
func newResource(ctx context.Context, defaultServiceName string) (*resource.Resource, error) {
	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(defaultServiceName)),
		resource.WithFromEnv(),
		resource.WithTelemetrySDK(),
	)
	switch {
	case errors.Is(err, resource.ErrPartialResource):
		// res still holds every attribute that parsed; one bad entry should not turn metrics off.
		log.Printf("telemetry: some resource attributes were ignored: %v", err)
	case err != nil:
		return nil, fmt.Errorf("create resource: %w", err)
	}
	return res, nil
}

func noopProvider() (metric.MeterProvider, func(context.Context) error, error) {
	return noop.NewMeterProvider(), func(context.Context) error { return nil }, nil
}
