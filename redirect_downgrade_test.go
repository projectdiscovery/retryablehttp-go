package retryablehttp_test

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// downgradeChain serves a TLS origin that redirects to a plain server on the
// same host, with plainHops servers in between, and records what the last one
// received.
func downgradeChain(t *testing.T, plainHops int) (string, func() http.Header) {
	t.Helper()

	var seen http.Header
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(destination.Close)

	next := destination.URL
	for i := 0; i < plainHops; i++ {
		target := next
		middle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusFound)
		}))
		t.Cleanup(middle.Close)
		next = middle.URL
	}

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", next)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	return origin.URL, func() http.Header { return seen }
}

func insecureClient(checkRedirect func(*http.Request, []*http.Request) error) *retryablehttp.Client {
	hc := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: checkRedirect,
	}
	return retryablehttp.NewClient(retryablehttp.Options{HttpClient: hc})
}

func credentialRequest(t *testing.T, url string) *retryablehttp.Request {
	t.Helper()
	req, err := retryablehttp.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer SECRET-TOKEN")
	req.Header.Set("Cookie", "session=SECRET-COOKIE")
	req.Header.Set("X-Api-Key", "SECRET-KEY")
	req.Header.Set("X-Trace-Id", "trace-1")
	req.Header.Set("Accept", "application/json")
	return req
}

// A hop that leaves TLS keeps the host and loses the protection, so no
// credential travels in clear after it, and a header that carries none does.
func TestRedirectDowngradeStripsCredentials(t *testing.T) {
	url, seen := downgradeChain(t, 0)
	resp, err := insecureClient(nil).Do(credentialRequest(t, url))
	require.NoError(t, err)
	_ = resp.Body.Close()

	headers := seen()
	require.Empty(t, headers.Get("Authorization"), "the authorization header was sent in clear")
	require.Empty(t, headers.Get("Cookie"), "the cookie was sent in clear")
	require.Empty(t, headers.Get("X-Api-Key"), "the api key was sent in clear")
	require.Equal(t, "trace-1", headers.Get("X-Trace-Id"), "a header that carries no credential stays")
	require.Equal(t, "application/json", headers.Get("Accept"), "a plain header stays")
}

// The rule holds for the rest of the chain: a second hop that comes from a
// plain connection does not make the credentials safe to send again.
func TestRedirectDowngradeStripsCredentialsForTheRestOfTheChain(t *testing.T) {
	url, seen := downgradeChain(t, 1)
	resp, err := insecureClient(nil).Do(credentialRequest(t, url))
	require.NoError(t, err)
	_ = resp.Body.Close()

	headers := seen()
	require.Empty(t, headers.Get("Authorization"), "the authorization header came back on the second plain hop")
	require.Empty(t, headers.Get("Cookie"), "the cookie came back on the second plain hop")
	require.Empty(t, headers.Get("X-Api-Key"), "the api key came back on the second plain hop")
	require.Equal(t, "trace-1", headers.Get("X-Trace-Id"), "a header that carries no credential stays")
}

// The control: a redirect that stays on TLS carries the credentials, so the
// rule is about the downgrade and not about redirects in general.
func TestRedirectThatStaysOnTLSKeepsCredentials(t *testing.T) {
	var seen http.Header
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	defer destination.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer origin.Close()

	resp, err := insecureClient(nil).Do(credentialRequest(t, origin.URL))
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.Equal(t, "Bearer SECRET-TOKEN", seen.Get("Authorization"), "a hop on TLS kept the credential")
	require.Equal(t, "SECRET-KEY", seen.Get("X-Api-Key"), "a hop on TLS kept the api key")
}

// The caller's own policy still runs, and it sees the request after the strip.
func TestRedirectPolicyRunsTheCallersPolicyAfterTheStrip(t *testing.T) {
	url, seen := downgradeChain(t, 0)
	var policySawAuthorization string
	policy := func(req *http.Request, via []*http.Request) error {
		policySawAuthorization = req.Header.Get("Authorization")
		return http.ErrUseLastResponse
	}

	resp, err := insecureClient(policy).Do(credentialRequest(t, url))
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.Empty(t, policySawAuthorization, "the caller's policy saw the credential")
	require.Nil(t, seen(), "the caller's policy stopped the redirect")
	require.Equal(t, http.StatusFound, resp.StatusCode, "the redirecting response is returned")
}

// The rule holds after the chain returns to TLS: a plaintext response chose
// where the chain went, so it can point at another TLS endpoint on the same
// hostname that it controls, and the credentials stay off.
func TestRedirectDowngradeHoldsWhenTheChainReturnsToTLS(t *testing.T) {
	var seen http.Header
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	defer destination.Close()

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer plain.Close()

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer origin.Close()

	resp, err := insecureClient(nil).Do(credentialRequest(t, origin.URL))
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.Empty(t, seen.Get("Authorization"), "the authorization header came back on the TLS hop after a plaintext one")
	require.Empty(t, seen.Get("X-Api-Key"), "the api key came back on the TLS hop after a plaintext one")
	require.Equal(t, "trace-1", seen.Get("X-Trace-Id"), "a header that carries no credential stays")
}

// A Location can carry credentials as userinfo, and net/http turns them into an
// Authorization header of its own before the transport runs.
func TestRedirectDowngradeDropsLocationUserinfo(t *testing.T) {
	var seen http.Header
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	}))
	defer destination.Close()

	u, err := url.Parse(destination.URL + "/landing")
	require.NoError(t, err)
	u.User = url.UserPassword("locuser", "locpass")

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, u.String(), http.StatusFound)
	}))
	defer origin.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, origin.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := insecureClient(nil).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.NotNil(t, seen, "the hop was never followed")
	require.Empty(t, seen.Get("Authorization"), "Location userinfo became an Authorization header in clear")
}

// net/http keeps the method and the body across a 307 or a 308, so a downgraded
// hop that still carries a body is refused rather than replayed.
func TestRedirectDowngradeRefusesAReplayableBody(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var hit bool
		destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hit = true
		}))
		origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, destination.URL+"/landing", code)
		}))

		const body = "user=a&password=hunter2"
		req, err := retryablehttp.NewRequest(http.MethodPost, origin.URL+"/login", strings.NewReader(body))
		require.NoError(t, err)
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(body)), nil
		}

		resp, err := insecureClient(nil).Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()

		require.False(t, hit, "the body was replayed in clear (code=%d)", code)
		require.Equal(t, code, resp.StatusCode, "the redirecting response is what gets reported (code=%d)", code)

		destination.Close()
		origin.Close()
	}
}
