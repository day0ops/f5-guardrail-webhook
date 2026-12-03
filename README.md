# F5 Guardrail Webhook

[![Release](https://github.com/day0ops/f5-guardrail-webhook/actions/workflows/release.yml/badge.svg)](https://github.com/day0ops/f5-guardrail-webhook/actions/workflows/release.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Image](https://img.shields.io/badge/registry-GAR-4285F4?logo=googlecloud)](https://console.cloud.google.com/artifacts/docker/field-engineering-apac/australia-southeast1/kasunt)

HTTP adapter for [agentgateway](https://agentgateway.dev)'s `promptGuard` webhook: calls F5 AI Guardrails' Scan API and translates the verdict into agentgateway's webhook action format (pass, mask, reject).

## What it does

- `GET /healthz` - liveness/readiness check.
- `POST /request` - scans the prompt against F5's Scan API. A blocked/flagged/rejected outcome rejects (403); redacted content masks the prompt; a malformed body rejects (400); a failed scan call rejects (503).
- `POST /response` - scans the response. This path never rejects: a blocked outcome masks the content to empty, redacted content masks with the redacted text, and a failed scan call also masks rather than raising a raw 5xx.
- Only `cleared` lets content through. An unrecognised or empty outcome, or `redacted` without redacted text, counts as a failed scan (`vendor_invalid_response`), so it fails closed.

> [!IMPORTANT]
> By default (`SCAN_MODE=gated`), F5 sees the full conversation before anything is redacted per-message - this catches attacks split across turns that scanning messages in isolation would miss. Redaction itself still happens per-message, so it never overwrites unrelated content. If the whole conversation needs a redaction that no single message reproduces (for example PII split across turns), the request is rejected and the response is masked to empty, since per-message masking cannot rewrite it. Set `SCAN_MODE=batch` to scan the whole conversation as one blob instead - cheaper (one call total), but only safe for single-turn prompts.

## Configuration

| Env var                   | Default  | Description                                                                                                                                                                                                                                                                                   |
| ------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `F5_AISEC_URL`            | required | Base URL of F5 AI Guardrails' hosted Scan API                                                                                                                                                                                                                                                 |
| `F5_AISEC_TOKEN`          | required | Bearer token for the Scan API                                                                                                                                                                                                                                                                 |
| `CAI_PROJECT`             | required | F5 project to scan against: its id, friendlyId or display name                                                                                                                                                                                                                                |
| `PORT`                    | `8000`   | HTTP listen port                                                                                                                                                                                                                                                                              |
| `SCAN_TIMEOUT_SECONDS`    | `15`     | Per-scan-call timeout, in seconds                                                                                                                                                                                                                                                             |
| `REQUEST_TIMEOUT_SECONDS` | `20`     | Timeout for a whole `/request` or `/response` evaluation across all its scan calls, in seconds. When it runs out the evaluation fails closed as `timeout`. Shutdown waits this long for in-flight evaluations.                                                                                |
| `SCAN_MODE`               | `gated`  | `gated`: one scan of the whole conversation decides block/no-block, then each message is scanned and redacted individually (1 call for a single message, 1+N otherwise). `batch`: one scan of the whole conversation only - cheaper, single-turn-safe only. Any other value is a fatal error. |

## Metrics

Metrics are off unless `OTEL_METRICS_EXPORTER` is set to `prometheus`, `otlp`, `console` or `none` (`none` and unset both disable metrics and open no listener). Setup failures are logged and never stop the service.

| Env var                                                           | Default                | Description                                                                                  |
| ----------------------------------------------------------------- | ---------------------- | -------------------------------------------------------------------------------------------- |
| `OTEL_METRICS_EXPORTER`                                           | unset (off)            | `prometheus`, `otlp`, `console` or `none`                                                    |
| `OTEL_EXPORTER_PROMETHEUS_HOST` / `OTEL_EXPORTER_PROMETHEUS_PORT` | `localhost` / `9464`   | Prometheus scrape listener. Set the host to `0.0.0.0` in Kubernetes so the pod is scrapable. |
| `OTEL_EXPORTER_OTLP_*`                                            | OTel SDK defaults      | Standard OTLP exporter settings (endpoint, protocol, headers)                                |
| `OTEL_SERVICE_NAME`                                               | `f5-guardrail-webhook` | `service.name` resource attribute                                                            |

| Instrument                      | Kind / unit             | Attributes                                                                                                  |
| ------------------------------- | ----------------------- | ----------------------------------------------------------------------------------------------------------- |
| `guardrail.evaluations`         | Counter, `{evaluation}` | `guardrail.provider.name`, `guardrail.target.type`, `guardrail.decision.type`, `error.type` (only when set) |
| `guardrail.evaluation.duration` | Histogram, `s`          | `guardrail.provider.name`, `guardrail.target.type`, `guardrail.decision.type`                               |
| `guardrail.findings`            | Counter, `{finding}`    | `guardrail.provider.name`, `guardrail.target.type`, `guardrail.risk.category`                               |

- `guardrail.provider.name` is always `f5`.
- `guardrail.target.type` is `llm_input` (`/request`) or `llm_output` (`/response`).
- `guardrail.decision.type` is `allow`, `modify` or `deny`. A failed request scan records `deny`; a failed response scan records `modify`.
- `error.type` is one of `timeout`, `canceled` (agentgateway abandoned the webhook call), `vendor_http_error`, `vendor_unreachable`, `vendor_invalid_response` or `invalid_request`, or the standard OTel fallback `_OTHER` for an unclassified error.
- Every `guardrail.evaluations` series the adapter can emit starts at 0 on startup, so Prometheus `rate()` and `increase()` count the first evaluation. `guardrail.findings` cannot start at 0 because risk categories come from the F5 project.
- Findings are counted once per decision. No message content or redacted text is ever used as an attribute.
- The F5 client is also instrumented by otelhttp, which adds the standard `http.client.request.duration` histogram for calls to the Scan API.

## Wiring it into agentgateway

Point an `EnterpriseAgentgatewayPolicy`'s `promptGuard` webhook at this service:

```yaml
spec:
  backend:
    ai:
      promptGuard:
        request:
          - webhook:
              backendRef: { name: f5-guardrail-webhook, port: 8000 }
        response:
          - webhook:
              backendRef: { name: f5-guardrail-webhook, port: 8000 }
```

> [!NOTE]
> Both endpoints always answer HTTP 200. The decision lives in the JSON body, not the transport status: `{"action": {"body"?, "status_code"?, "reason"}}`.

## Development

```bash
go vet ./...
go test ./... -race
go build ./cmd/f5-guardrail-webhook
```
