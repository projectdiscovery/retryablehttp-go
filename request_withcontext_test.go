package retryablehttp_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
)

// WithContext follows http.Request.WithContext: it returns a shallow copy
// carrying the new context and leaves the original request untouched, so a
// caller can derive a per-attempt context from a base request without
// cancelling (or otherwise changing) the base.
func TestRequestWithContextDoesNotMutateOriginal(t *testing.T) {
	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	req, err := retryablehttp.NewRequestWithContext(baseCtx, http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext failed: %v", err)
	}
	req.Auth = &retryablehttp.Auth{Type: retryablehttp.DigestAuth, Username: "user", Password: "pass"}
	req.Metrics.Retries = 2

	derivedCtx, cancelDerived := context.WithCancel(context.Background())
	derived := req.WithContext(derivedCtx)

	if derived == req {
		t.Fatal("WithContext returned the original request, want a copy")
	}
	if derived.Context() != derivedCtx {
		t.Fatal("derived request does not carry the new context")
	}
	if req.Context() != baseCtx {
		t.Fatal("WithContext changed the original request's context")
	}

	// Cancelling the derived context must not cancel the base request.
	cancelDerived()
	if req.Context().Err() != nil {
		t.Fatalf("cancelling the derived context cancelled the original: %v", req.Context().Err())
	}

	// The copy keeps the wrapper state of the original.
	if derived.Auth != req.Auth {
		t.Fatal("derived request lost Auth")
	}
	if derived.Metrics != req.Metrics {
		t.Fatalf("derived request lost Metrics: got %+v, want %+v", derived.Metrics, req.Metrics)
	}
	if derived.URL != req.URL {
		t.Fatal("derived request lost URL")
	}
}
