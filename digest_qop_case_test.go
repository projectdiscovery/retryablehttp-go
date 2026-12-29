package retryablehttp

import (
	"crypto/md5"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
)

func TestDigestChallengeQOPCaseInsensitive(t *testing.T) {
	for _, tt := range []struct {
		qop, want string
	}{
		{"auth", "auth"},
		{"Auth", "Auth"},
		{"AUTH", "AUTH"},
		{"AUTH, AUTH-INT", "AUTH"},
		{"Auth-Int", "Auth-Int"},
		{"auth-int, AUTH", "AUTH"},
	} {
		h := http.Header{}
		h.Set("WWW-Authenticate", `Digest realm="r", nonce="n", qop="`+tt.qop+`"`)
		c, ok := findDigestChallenge(h)
		if !ok {
			t.Errorf("qop=%q: challenge rejected", tt.qop)
			continue
		}
		if c.qop != tt.want {
			t.Errorf("qop=%q: got %q, want %q", tt.qop, c.qop, tt.want)
		}
	}
}

func TestDigestAuthorizationQOPSpelling(t *testing.T) {
	const (
		realm  = "testrealm@host.com"
		nonce  = "dcd98b7102dd2f0e8b11d0f600bfb0c093"
		opaque = "5ccc069c403ebaf9f0171e9517f40e41"
		uri    = "/dir/index.html"
		cnonce = "0a4f113b"
		user   = "Mufasa"
		pass   = "Circle Of Life"
	)
	auth := &Auth{Type: DigestAuth, Username: user, Password: pass}

	md5hex := func(parts ...string) string {
		sum := md5.Sum([]byte(strings.Join(parts, ":")))
		return hex.EncodeToString(sum[:])
	}
	wantResponse := func(qop, method, body string) string {
		ha1 := md5hex(user, realm, pass)
		ha2 := md5hex(method, uri)
		if strings.EqualFold(qop, "auth-int") {
			ha2 = md5hex(method, uri, md5hex(body))
		}
		return md5hex(ha1, nonce, "00000001", cnonce, qop, ha2)
	}

	tests := []struct {
		name, qop, wantQOP, method, body string
	}{
		{
			name:    "lowercase auth is unchanged",
			qop:     "auth",
			wantQOP: "auth",
			method:  http.MethodGet,
		},
		{
			name:    "Auth keeps the server spelling",
			qop:     "Auth",
			wantQOP: "Auth",
			method:  http.MethodGet,
		},
		{
			name:    "AUTH, AUTH-INT prefers AUTH and keeps that spelling",
			qop:     "AUTH, AUTH-INT",
			wantQOP: "AUTH",
			method:  http.MethodGet,
		},
		{
			name:    "Auth-Int hashes the body",
			qop:     "Auth-Int",
			wantQOP: "Auth-Int",
			method:  http.MethodPost,
			body:    "hello",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			h.Set("WWW-Authenticate", `Digest realm="`+realm+`", qop="`+tt.qop+`", nonce="`+nonce+`", opaque="`+opaque+`"`)
			c, ok := findDigestChallenge(h)
			if !ok {
				t.Fatalf("qop=%q: challenge rejected", tt.qop)
			}
			got := c.authorization(auth, tt.method, uri, []byte(tt.body), cnonce)
			_, fields, _ := cutChallenge(got)
			if fields["qop"] != tt.wantQOP {
				t.Errorf("Authorization qop=%q, want %q\nheader: %s", fields["qop"], tt.wantQOP, got)
			}
			want := wantResponse(tt.wantQOP, tt.method, tt.body)
			if fields["response"] != want {
				t.Errorf("response=%q, want %q computed with qop %q\nheader: %s", fields["response"], want, tt.wantQOP, got)
			}
			if !strings.Contains(got, "qop="+tt.wantQOP+",") {
				t.Errorf("Authorization header missing qop=%s: %s", tt.wantQOP, got)
			}
		})
	}

	// RFC 2617 section 3.5 prints this lowercase exchange; the header and
	// response must stay the same as before this change.
	h := http.Header{}
	h.Set("WWW-Authenticate", `Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"`)
	c, ok := findDigestChallenge(h)
	if !ok {
		t.Fatal("RFC 2617 challenge rejected")
	}
	got := c.authorization(auth, http.MethodGet, uri, nil, cnonce)
	want := `Digest username="Mufasa", realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", uri="/dir/index.html", qop=auth, nc=00000001, cnonce="0a4f113b", response="6629fae49393a05397450978507c4ef1", opaque="5ccc069c403ebaf9f0171e9517f40e41"`
	if got != want {
		t.Errorf("lowercase Authorization changed:\ngot  %s\nwant %s", got, want)
	}
}
