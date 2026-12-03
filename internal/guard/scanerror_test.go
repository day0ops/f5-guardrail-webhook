package guard_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/day0ops/f5-guardrail-webhook/internal/guard"
)

func TestScanErrorType_UnwrapsKind(t *testing.T) {
	err := fmt.Errorf("wrap: %w", &guard.ScanError{Kind: guard.ScanErrorTimeout, Err: errors.New("x")})
	if got := guard.ScanErrorType(err); got != "timeout" {
		t.Errorf("ScanErrorType() = %q, want %q", got, "timeout")
	}
}

func TestScanErrorType_UnknownIsOther(t *testing.T) {
	if got := guard.ScanErrorType(errors.New("x")); got != "_OTHER" {
		t.Errorf("ScanErrorType() = %q, want %q", got, "_OTHER")
	}
}
