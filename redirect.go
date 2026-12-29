package retryablehttp

import (
	"net/http"
	"net/url"
	"strings"
)

// RedirectPolicy returns a redirect policy that removes every credential from a
// hop that leaves TLS, then runs next, which may be nil.
//
// net/http drops Authorization, WWW-Authenticate and Cookie when the domain
// changes and nothing when only the scheme does, so a redirect from https to
// plain http on the same host carries the credentials in clear: the request
// line and every header after it travel unprotected. A hop to plain http from a
// chain that was ever on https is treated as a downgrade for the rest of the
// chain, because a later hop that comes from a plain connection has not made
// the credentials safe to attach again.
func RedirectPolicy(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		StripCredentialsOnDowngrade(req, via)
		if next != nil {
			return next(req, via)
		}
		return nil
	}
}

// StripCredentialsOnDowngrade removes from req the credentials that must not
// follow a hop to plain http: the ones net/http copied from the previous
// request, and the ones whose name says they carry a credential. A header that
// carries none stays, and so does a Host line, which names the target rather
// than authenticating to it.
func StripCredentialsOnDowngrade(req *http.Request, via []*http.Request) {
	if req == nil || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "http") {
		return
	}
	if !chainLeftTLS(via) {
		return
	}
	for key := range req.Header {
		name, _, _ := strings.Cut(key, ":")
		if !isCredentialHeaderName(name) {
			continue
		}
		delete(req.Header, key)
	}
}

// chainLeftTLS reports whether any hop of the chain was on https.
func chainLeftTLS(via []*http.Request) bool {
	for _, hop := range via {
		if hop != nil && hop.URL != nil && strings.EqualFold(hop.URL.Scheme, "https") {
			return true
		}
	}
	return false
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

// urlScheme is the scheme of a URL, or an empty string.
func urlScheme(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme)
}
