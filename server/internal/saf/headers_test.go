package saf

import (
	"net/http/httptest"
	"testing"
)

// The console is cross-origin isolated; guard.js stays loadable by the bank's
// payment pages, which embed it from another origin.
func TestSecurityHeaders(t *testing.T) {
	a := newTestApp(t)
	h := a.Handler()
	get := func(path string) map[string]string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		out := map[string]string{}
		for _, k := range []string{"Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy", "X-Frame-Options", "Content-Security-Policy", "X-Content-Type-Options"} {
			out[k] = w.Header().Get(k)
		}
		return out
	}
	c := get("/")
	want := map[string]string{"Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp",
		"Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}
	for k, v := range want {
		if c[k] != v {
			t.Errorf("console %s = %q, want %q", k, c[k], v)
		}
	}
	if c["Content-Security-Policy"] == "" {
		t.Error("console without CSP")
	}
	if g := get("/guard.js")["Cross-Origin-Resource-Policy"]; g != "cross-origin" {
		t.Errorf("guard.js CORP = %q, want cross-origin", g)
	}
}
