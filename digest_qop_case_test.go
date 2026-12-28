package retryablehttp

import (
	"net/http"
	"testing"
)

func TestDigestChallengeQOPCaseInsensitive(t *testing.T) {
	for _, qop := range []string{"auth", "Auth", "AUTH", "AUTH, AUTH-INT", "Auth-Int"} {
		h := http.Header{}
		h.Set("WWW-Authenticate", `Digest realm="r", nonce="n", qop="`+qop+`"`)
		c, ok := findDigestChallenge(h)
		if !ok {
			t.Errorf("qop=%q: challenge rejected", qop)
			continue
		}
		want := "auth"
		if qop == "Auth-Int" {
			want = "auth-int"
		}
		if c.qop != want {
			t.Errorf("qop=%q: got %q, want %q", qop, c.qop, want)
		}
	}
}
