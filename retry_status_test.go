package retryablehttp_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
)

func newClient(t *testing.T, opts retryablehttp.Options) *retryablehttp.Client {
	t.Helper()
	return retryablehttp.NewWithHTTPClient(&http.Client{}, opts)
}

// A status the caller named is retried; one it did not is returned as-is.
func TestRetryStatusPolicyRetriesOnlyNamedStatuses(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if r.URL.Path == "/busy" && n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/gone" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newClient(t, retryablehttp.Options{
		RetryMax: 2, RetryWaitMin: time.Millisecond, RetryWaitMax: 2 * time.Millisecond,
		CheckRetry: retryablehttp.RetryStatusPolicy(http.StatusServiceUnavailable),
	})

	req, err := retryablehttp.NewRequest("GET", srv.URL+"/busy", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("a retried 503 should end in the 200: %v", err)
	}
	_ = resp.Body.Close()
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("attempts = %d, want 2 (503 retried, then 200)", got)
	}

	atomic.StoreInt32(&attempts, 0)
	req, err = retryablehttp.NewRequest("GET", srv.URL+"/gone", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = c.Do(req)
	if err != nil {
		t.Fatalf("an unlisted 404 should come back without an error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("attempts = %d, want 1 (404 is not in the policy)", got)
	}
}

// The policy does not lose the default behaviour: a transport error still retries.
func TestRetryStatusPolicyKeepsTransportErrorRetries(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("no hijacker")
			}
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newClient(t, retryablehttp.Options{
		RetryMax: 1, RetryWaitMin: time.Millisecond, RetryWaitMax: 2 * time.Millisecond,
		CheckRetry: retryablehttp.RetryStatusPolicy(http.StatusTooManyRequests),
	})
	req, err := retryablehttp.NewRequest("GET", srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("a dropped connection should still be retried: %v", err)
	}
	_ = resp.Body.Close()
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
}

// A retried POST sends its body again, not an empty one.
func TestRetriedStatusResendsTheBody(t *testing.T) {
	var secondBody string
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if atomic.AddInt32(&attempts, 1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		secondBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newClient(t, retryablehttp.Options{
		RetryMax: 1, RetryWaitMin: time.Millisecond, RetryWaitMax: 2 * time.Millisecond,
		CheckRetry: retryablehttp.RetryStatusPolicy(http.StatusTooManyRequests),
	})
	req, err := retryablehttp.NewRequest("POST", srv.URL, bytes.NewReader([]byte("payload-body")))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	_ = resp.Body.Close()
	if secondBody != "payload-body" {
		t.Fatalf("second attempt body = %q, want the full payload", secondBody)
	}
}

// The wait comes from the header, not from the wrapped backoff, and it is capped.
func TestRetryAfterBeatsTheWrappedBackoffAndIsCapped(t *testing.T) {
	resp := &http.Response{Header: http.Header{}}
	resp.Header.Set("Retry-After", "5")
	// A backoff that always asks for 1ms: any longer wait came from the header.
	oneMillisecond := func(min, max time.Duration, attempt int, _ *http.Response) time.Duration {
		return time.Millisecond
	}
	capped := retryablehttp.RetryAfterBackoff(oneMillisecond, 200*time.Millisecond)
	if got := capped(time.Millisecond, time.Millisecond, 0, resp); got != 200*time.Millisecond {
		t.Fatalf("capped wait = %v, want 200ms", got)
	}
	uncapped := retryablehttp.RetryAfterBackoff(oneMillisecond, 0)
	if got := uncapped(time.Millisecond, time.Millisecond, 0, resp); got != 5*time.Second {
		t.Fatalf("uncapped wait = %v, want 5s", got)
	}
}

// An HTTP-date is read as an absolute time, a past date waits nothing, and a
// value that is neither falls through to the wrapped backoff.
func TestRetryAfterParsesDatesAndIgnoresJunk(t *testing.T) {
	fallback := func(min, max time.Duration, attempt int, _ *http.Response) time.Duration {
		return 7 * time.Millisecond
	}
	backoff := retryablehttp.RetryAfterBackoff(fallback, 0)

	future := &http.Response{Header: http.Header{}}
	future.Header.Set("Retry-After", time.Now().Add(2*time.Second).UTC().Format(http.TimeFormat))
	if got := backoff(0, 0, 0, future); got < time.Second || got > 3*time.Second {
		t.Fatalf("date wait = %v, want about 2s", got)
	}

	past := &http.Response{Header: http.Header{}}
	past.Header.Set("Retry-After", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat))
	if got := backoff(0, 0, 0, past); got != 0 {
		t.Fatalf("past date wait = %v, want 0", got)
	}

	junk := &http.Response{Header: http.Header{}}
	junk.Header.Set("Retry-After", "soon")
	if got := backoff(0, 0, 0, junk); got != 7*time.Millisecond {
		t.Fatalf("junk wait = %v, want the wrapped backoff", got)
	}

	if got := backoff(0, 0, 0, nil); got != 7*time.Millisecond {
		t.Fatalf("nil response wait = %v, want the wrapped backoff", got)
	}
}

// End to end: the wait between the two attempts comes from the header and not
// from the wrapped backoff. The cap keeps the test fast; the same path with a
// larger cap waits the full Retry-After (measured: 1 s for "Retry-After: 1").
func TestRetryAfterIsHonouredEndToEnd(t *testing.T) {
	var attempts int32
	var gap time.Duration
	var first time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			first = time.Now()
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		gap = time.Since(first)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newClient(t, retryablehttp.Options{
		RetryMax: 1, RetryWaitMin: time.Millisecond, RetryWaitMax: time.Millisecond,
		CheckRetry: retryablehttp.RetryStatusPolicy(http.StatusTooManyRequests),
		Backoff:    retryablehttp.RetryAfterBackoff(retryablehttp.DefaultBackoff(), 150*time.Millisecond),
	})
	req, err := retryablehttp.NewRequest("GET", srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("final status = %d, want 200 after the retry", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
	if gap < 100*time.Millisecond {
		t.Fatalf("waited %v between attempts; the header asked for 5s capped at 150ms, so the wrapped 1ms backoff was used instead", gap)
	}
}
