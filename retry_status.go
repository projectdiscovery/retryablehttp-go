package retryablehttp

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

// RetryStatusPolicy returns a CheckRetry that retries the given HTTP statuses
// and keeps the default recoverable-error behaviour for everything else.
//
// The default policy retries transport errors only: a 429 or a 503 arrives as
// a response with no error, so the client hands it straight back to the caller.
// That is the right default for a scanner, where the caller owns rate limiting
// and a retried request costs another probe, so this is opt-in: pass it as
// Options.CheckRetry when the caller wants the server's own signal to decide.
//
// A status in the list is retried regardless of the body, because the caller
// named it. A status outside the list is returned to the caller, not retried.
func RetryStatusPolicy(statusCodes ...int) func(ctx context.Context, resp *http.Response, err error) (bool, error) {
	retryable := make(map[int]struct{}, len(statusCodes))
	for _, code := range statusCodes {
		retryable[code] = struct{}{}
	}
	return func(ctx context.Context, resp *http.Response, err error) (bool, error) {
		// A transport error, a cancelled context or a permanent error is the
		// default policy's call, not this one's.
		if err != nil || resp == nil {
			return CheckRecoverableErrors(ctx, resp, err)
		}
		if _, ok := retryable[resp.StatusCode]; ok {
			return true, nil
		}
		return false, nil
	}
}

// RetryAfterBackoff wraps a backoff so that a response carrying Retry-After
// waits as long as the server asked, capped at max.
//
// Retry-After is the server's own answer to "when may I come back": delta
// seconds or an HTTP date (RFC 9110, section 10.2.3). Ignoring it turns an
// opted-in retry into a hammer, and honouring it unconditionally lets a server
// park a client for a day, so the wait is clamped to max — the same ceiling the
// wrapped backoff already uses. A missing, unparseable or past value falls
// through to the wrapped backoff unchanged.
func RetryAfterBackoff(next Backoff, max time.Duration) Backoff {
	return func(min, maxWait time.Duration, attemptNum int, resp *http.Response) time.Duration {
		wait := next(min, maxWait, attemptNum, resp)
		if resp == nil {
			return wait
		}
		header := resp.Header.Get("Retry-After")
		if header == "" {
			return wait
		}
		requested, ok := parseRetryAfter(header, time.Now())
		if !ok {
			return wait
		}
		if max > 0 && requested > max {
			return max
		}
		if requested < 0 {
			return 0
		}
		return requested
	}
}

// parseRetryAfter reads a Retry-After value: delta-seconds, or an HTTP date.
// It reports false when the value is neither, so the caller can keep its own
// backoff rather than guess.
func parseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0, false
		}
		return time.Duration(seconds) * time.Second, true
	}
	if at, err := http.ParseTime(value); err == nil {
		return at.Sub(now), true
	}
	return 0, false
}
