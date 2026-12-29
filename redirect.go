package retryablehttp

import (
	"net/http"
	"strings"
)

// RedirectPolicy returns a redirect policy that removes every credential from a
// chain that has left TLS, then runs next, which may be nil.
//
// net/http drops Authorization, WWW-Authenticate and Cookie when the domain
// changes and nothing when only the scheme does, so a redirect from https to
// plain http on the same host carries the credentials in clear: the request
// line and every header after it travel unprotected. A hop to plain http from a
// chain that was ever on https is a downgrade for the rest of the chain,
// including a later hop that is back on TLS: a plaintext response chose where
// the chain went and can point at another TLS endpoint on the same hostname.
//
// A downgraded hop that still carries a request body is refused with
// [http.ErrUseLastResponse] rather than replayed: net/http keeps the method and
// the body across a 307 or a 308, so the body would travel in clear.
func RedirectPolicy(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if isDowngrade(req, via) {
			if hasRequestBody(req) {
				return http.ErrUseLastResponse
			}
			StripCredentialsOnDowngrade(req, via)
		}
		if next != nil {
			return next(req, via)
		}
		return nil
	}
}

// isDowngrade reports whether req leaves TLS after a chain that was on https.
func isDowngrade(req *http.Request, via []*http.Request) bool {
	return req != nil && req.URL != nil && chainLeftTLS(req, via)
}

// hasRequestBody reports whether a hop still carries a request body. A nil
// ContentLength on a non-nil body means unknown, not empty, and net/http
// replays such a body across a 307 or a 308 when it has a GetBody.
func hasRequestBody(req *http.Request) bool {
	if req == nil {
		return false
	}
	if req.Body != nil && req.Body != http.NoBody {
		return true
	}
	return req.ContentLength > 0
}

// StripCredentialsOnDowngrade removes from req the credentials that must not
// follow a hop to plain http: the ones net/http copied from the previous
// request, and the ones whose name says they carry a credential. A header that
// carries none stays, and so does a Host line, which names the target rather
// than authenticating to it.
func StripCredentialsOnDowngrade(req *http.Request, via []*http.Request) {
	if !isDowngrade(req, via) {
		return
	}
	// A Location can carry credentials as userinfo, and net/http turns them into
	// an Authorization header of its own before the transport runs, so the header
	// strip alone would leave them to be rebuilt from the URL.
	req.URL.User = nil
	for key := range req.Header {
		name, _, _ := strings.Cut(key, ":")
		if !isCredentialHeaderName(name) {
			continue
		}
		delete(req.Header, key)
	}
}

// chainLeftTLS reports whether the chain has been through a plaintext hop after
// an https one, counting the hop being prepared. A chain that starts on plain
// http is untouched until it reaches TLS and leaves it; once it has left, it has
// left for good, because the plaintext response chose where the chain went and
// can point at another TLS endpoint on the same hostname.
func chainLeftTLS(req *http.Request, via []*http.Request) bool {
	sawTLS := false
	for _, hop := range via {
		if hop == nil || hop.URL == nil {
			continue
		}
		if strings.EqualFold(hop.URL.Scheme, "https") {
			sawTLS = true
			continue
		}
		if sawTLS && strings.EqualFold(hop.URL.Scheme, "http") {
			return true
		}
	}
	return sawTLS && req.URL != nil && strings.EqualFold(req.URL.Scheme, "http")
}

// credentialHeaderNames are the header names that carry a credential whatever
// the target is.
var credentialHeaderNames = map[string]struct{}{
	"authorization":        {},
	"proxy-authorization":  {},
	"cookie":               {},
	"cookie2":              {},
	"x-api-key":            {},
	"api-key":              {},
	"apikey":               {},
	"x-auth-token":         {},
	"x-access-token":       {},
	"private-token":        {},
	"x-gitlab-token":       {},
	"x-amz-security-token": {},
	"x-goog-api-key":       {},
	"x-session-token":      {},
	"x-csrf-token":         {},
	"x-xsrf-token":         {},
}

// credentialHeaderNameMarkers are the parts of a header name that make it a
// credential even when the exact name is not listed above. A header wrongly
// dropped from a hop in clear costs a request; a credential wrongly sent costs
// the credential.
var credentialHeaderNameMarkers = []string{
	"token", "secret", "password", "passwd", "credential", "session",
	"api-key", "apikey", "auth", "cookie",
}

// isCredentialHeaderName reports whether a header name carries a credential.
func isCredentialHeaderName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	if _, ok := credentialHeaderNames[name]; ok {
		return true
	}
	for _, marker := range credentialHeaderNameMarkers {
		if strings.Contains(name, marker) {
			return true
		}
	}
	// X-Api-Key, X-Client-Key and the like.
	return strings.HasSuffix(name, "key")
}
