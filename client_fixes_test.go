package retryablehttp

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// setKillIdleConnections documents: "The user has enabled it by default, in
// which case we have nothing to do." Its condition used || instead of &&, so
// a user-set KillIdleConn with a custom http.Client was overwritten by the
// transport-derived value.
func TestKillIdleConnUserSetPreserved(t *testing.T) {
	c := NewClient(Options{
		KillIdleConn: true,
		HttpClient:   &http.Client{Transport: DefaultReusePooledTransport()},
	})
	if c == nil {
		t.Fatal("NewClient returned nil")
	}
	if !c.options.KillIdleConn {
		t.Fatal("user-set KillIdleConn=true was overwritten to false")
	}

	// deriving still works when the user did not set it
	c = NewClient(Options{
		HttpClient: &http.Client{Transport: DefaultHostSprayingTransport()},
	})
	if c == nil {
		t.Fatal("NewClient returned nil")
	}
	if !c.options.KillIdleConn {
		t.Fatal("DisableKeepAlives transport should enable KillIdleConn")
	}
}

// The 30% per-request timeout adjustment was applied only to the HTTP/1
// client; the HTTP/2 fallback kept the full timeout.
func TestTimeoutAdjustAppliesToFallbackClient(t *testing.T) {
	c := NewClient(Options{Timeout: 60 * time.Second, RetryMax: 5})
	if c == nil {
		t.Fatal("NewClient returned nil")
	}
	if c.HTTPClient.Timeout != c.HTTPClient2.Timeout {
		t.Fatalf("fallback client timeout not adjusted: http1=%v http2=%v", c.HTTPClient.Timeout, c.HTTPClient2.Timeout)
	}
}

// SetBodyStream used to install the body before validating its length, so a
// stream shorter than bodySize left the request half-configured on error:
// Body set, ContentLength unset.
func TestSetBodyStreamErrorLeavesRequestUntouched(t *testing.T) {
	req, err := NewRequest("POST", "http://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	err = req.SetBodyStream(strings.NewReader("abc"), 10)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want %v", err, io.ErrUnexpectedEOF)
	}
	if req.Body != nil || req.GetBody != nil {
		t.Fatal("failed SetBodyStream left the request body installed")
	}
}
