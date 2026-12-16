# F5 Guardrail Webhook

[![Release](https://github.com/day0ops/f5-guardrail-webhook/actions/workflows/release.yml/badge.svg)](https://github.com/day0ops/f5-guardrail-webhook/actions/workflows/release.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Image](https://img.shields.io/badge/registry-GAR-4285F4?logo=googlecloud)](https://console.cloud.google.com/artifacts/docker/field-engineering-apac/australia-southeast1/kasunt)

HTTP adapter for [agentgateway](https://agentgateway.dev)'s `promptGuard` webhook: calls F5 AI Guardrails' Scan API and translates the verdict into agentgateway's webhook action format (pass, mask, reject).

## What it does

- `GET /healthz` - liveness/readiness check.
- `POST /request` - scans the prompt against F5's Scan API. A blocked/flagged/rejected outcome rejects (403); redacted content masks the prompt; a malformed body rejects (400); a failed scan call rejects (503).
- `POST /response` - scans the response. This path never rejects: a blocked outcome masks the content to empty, redacted content masks with the redacted text, and a failed scan call also masks rather than raising a raw 5xx.
- `POST /response/stream` - scans one window of a streamed response. agentgateway does not apply a mask to streamed content, so this path rejects anything that is not cleared: a blocked or redacted outcome rejects (403), a malformed body rejects (400) and a failed scan call rejects (503). agentgateway then ends the stream with a `guardrail_blocked` error event. See [Streamed responses](#streamed-responses).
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
| `REQUEST_TIMEOUT_SECONDS` | `20`     | Timeout for a whole `/request`, `/response` or `/response/stream` evaluation across all its scan calls, in seconds. When it runs out the evaluation fails closed as `timeout`. Shutdown waits this long for in-flight evaluations.                                                                                |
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
- `guardrail.target.type` is `llm_input` (`/request`) or `llm_output` (`/response` and `/response/stream`).
- `guardrail.decision.type` is `allow`, `modify` or `deny`. A failed scan records `deny` on `/request` and `/response/stream`, and `modify` on `/response`.
- `error.type` is one of `timeout`, `canceled` (agentgateway abandoned the webhook call), `vendor_http_error`, `vendor_unreachable`, `vendor_invalid_response` or `invalid_request`, or the standard OTel fallback `_OTHER` for an unclassified error.
- Every `guardrail.evaluations` series the adapter can emit starts at 0 on startup, so Prometheus `rate()` and `increase()` count the first evaluation. `guardrail.findings` cannot start at 0 because risk categories come from the F5 project.
- Findings are counted once per decision. No message content or redacted text is ever used as an attribute.
- On `/response/stream` each window of a streamed response is its own decision, so a streamed response records one evaluation per window, and `llm_output` counts mix buffered responses and stream windows.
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
> Every endpoint always answers HTTP 200. The decision lives in the JSON body, not the transport status: `{"action": {"body"?, "status_code"?, "reason"}}`.

### Streamed responses

This describes agentgateway `v2026.12.1`. By default agentgateway runs response guards on buffered responses only. With `promptGuard.streaming: Enabled` it also checks streamed responses, in windows of about 1 KB of text plus a 256-byte overlap, and sends each window to the webhook as a single choice. It does not apply a mask to a window, so `/response` cannot change a stream. Send streamed windows to `/response/stream` instead by setting the webhook's `:path` from `llm.streaming`:

```yaml
spec:
  backend:
    ai:
      promptGuard:
        streaming: Enabled
        response:
          - webhook:
              backendRef: { name: f5-guardrail-webhook, port: 8000 }
              headers:
                ":path": 'default(llm.streaming, true) ? "/response/stream" : "/response"'
```

Non-streamed responses keep masking. On a stream, flagged content is cut off rather than redacted: the client gets the text that passed before the flagged window, then a `guardrail_blocked` error event. The HTTP status is already 200 by then. If `llm.streaming` is missing, the `default` routes the response to `/response/stream`, so content F5 flags is rejected rather than passed unmasked. The overlap lets a later window catch a finding that started in the one before, but that earlier window has already been delivered, so the first part of a finding that straddles a window boundary reaches the client. Each window costs one Scan API call, and content that spans more than the overlap can be missed.

## Development

```bash
go vet ./...
go test ./... -race
go build ./cmd/f5-guardrail-webhook
```
