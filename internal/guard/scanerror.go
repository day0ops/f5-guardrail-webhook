package guard

import "errors"

// ScanErrorKind classifies why a scan failed, using OpenTelemetry error.type values.
type ScanErrorKind string

// Scan error kinds.
const (
	ScanErrorTimeout               ScanErrorKind = "timeout"
	ScanErrorCanceled              ScanErrorKind = "canceled"
	ScanErrorVendorHTTP            ScanErrorKind = "vendor_http_error"
	ScanErrorVendorUnreachable     ScanErrorKind = "vendor_unreachable"
	ScanErrorVendorInvalidResponse ScanErrorKind = "vendor_invalid_response"
)

// errorTypeOther is the OpenTelemetry fallback error.type for unclassified errors.
const errorTypeOther = "_OTHER"

// ScanError is a scan failure tagged with its Kind.
type ScanError struct {
	Kind ScanErrorKind
	Err  error
}

// Error returns the wrapped error's message.
func (e *ScanError) Error() string { return e.Err.Error() }

// Unwrap returns the wrapped error.
func (e *ScanError) Unwrap() error { return e.Err }

// ScanErrorTypes lists every value ScanErrorType can return.
func ScanErrorTypes() []string {
	return []string{
		string(ScanErrorTimeout),
		string(ScanErrorCanceled),
		string(ScanErrorVendorHTTP),
		string(ScanErrorVendorUnreachable),
		string(ScanErrorVendorInvalidResponse),
		errorTypeOther,
	}
}

// ScanErrorType returns the Kind of a *ScanError in err's chain, or "_OTHER" if there is none.
func ScanErrorType(err error) string {
	var scanErr *ScanError
	if errors.As(err, &scanErr) {
		return string(scanErr.Kind)
	}
	return errorTypeOther
}
