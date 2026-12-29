package retryablehttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// failingOnce returns a server that answers 500 to the first request and 200
// afterwards, and the bodies it received.
func failingOnce(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()

	var mu sync.Mutex
	var bodies []string
	first := true
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		retry := first
		first = false
		mu.Unlock()
		if retry {
			w.WriteHeader(http.StatusInternalServerError)

			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)

	return ts, func() []string {
		mu.Lock()
		defer mu.Unlock()

		return append([]string(nil), bodies...)
	}
}

// retryOn500 retries the first 500 and stops after it.
func retryOn500(_ context.Context, resp *http.Response, err error) (bool, error) {
	if err != nil {
		return false, err
	}

	return resp.StatusCode == http.StatusInternalServerError, nil
}

func testClient() Client {
	options := DefaultOptionsSingle
	options.RetryMax = 2
	options.RetryWaitMin = 1
	options.RetryWaitMax = 1
	options.CheckRetry = retryOn500

	return *NewClient(options)
}

// A body that cannot be read again is refused before the retry, instead of a
// second request going out with an empty body.
func TestDoRefusesToRetryABodyItCannotReadAgain(t *testing.T) {
	ts, bodies := failingOnce(t)

	raw, err := http.NewRequest(http.MethodPost, ts.URL, io.NopCloser(strings.NewReader("payload=1")))
	require.NoError(t, err)
	raw.GetBody = nil

	client := testClient()
	_, err = client.Do(&Request{Request: raw})

	require.Error(t, err)
	require.Contains(t, err.Error(), "cannot retry")
	require.Equal(t, []string{"payload=1"}, bodies(), "the retried request is not sent")
}

// A body set through the request setters is replayed as it is.
func TestDoReplaysABodyThatCanBeReadAgain(t *testing.T) {
	ts, bodies := failingOnce(t)

	req, err := NewRequest(http.MethodPost, ts.URL, nil)
	require.NoError(t, err)
	require.NoError(t, req.SetBodyString("payload=1"))

	client := testClient()
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	require.Equal(t, []string{"payload=1", "payload=1"}, bodies())
}

// A request without a body retries as it always did.
func TestDoRetriesARequestWithoutABody(t *testing.T) {
	ts, bodies := failingOnce(t)

	req, err := NewRequest(http.MethodGet, ts.URL, nil)
	require.NoError(t, err)

	client := testClient()
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	require.Equal(t, []string{"", ""}, bodies())
}
