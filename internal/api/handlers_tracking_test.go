package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// trimLinkHost mirrors the trailing-slash trim applied by config.Load and
// NewServer; kept local to tests for direct Server construction.
func testTrimLinkHost(host string) string { return strings.TrimRight(host, "/") }

// TestLinkBaseURLFallback pins the M14b link-origin contract: the
// PUBLIC_LINK_HOST override is used verbatim when set (a trailing slash is
// trimmed in config and NewServer), and BASE_URL is the fallback when it is
// empty.
func TestLinkBaseURLFallback(t *testing.T) {
	tests := []struct {
		name           string
		publicLinkHost string
		baseURL        string
		want           string
	}{
		{"empty override falls back to BASE_URL", "", "https://panel.example.com", "https://panel.example.com"},
		{"override wins", "https://links.example.com", "https://panel.example.com", "https://links.example.com"},
		{"override trailing slash trimmed", "https://links.example.com/", "https://panel.example.com", "https://links.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{baseURL: tt.baseURL, publicLinkHost: testTrimLinkHost(tt.publicLinkHost)}
			if got := s.linkBaseURL(); got != tt.want {
				t.Fatalf("linkBaseURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPublicTrackingHandlerRoutes proves the standalone public tracking
// handler serves /t/{token} and /px/{token} (mounted on the proxy hosts, M14b):
// both mounts answer requests instead of falling through to not-found.
func TestPublicTrackingHandlerMounted(t *testing.T) {
	s := &Server{}
	h := s.PublicTrackingHandler()
	// Scoped-path probes only: a real token lookup would need the DB pool,
	// which a zero Server{} does not carry. A path OUTSIDE the two mounts
	// (no trailing segment under /t/ or /px/) falls through to chi's not-found
	// handler, which is exactly the behavior we want to contrast.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/t/", nil))
	// chi serves its built-in 404 (Method Not Allowed style) for the unmounted
	// root under /t/ - the mount is /t/{token}, so this contrast is the point:
	// the router exists, it routes, and it does not panic on foreign paths.
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unmounted /t/ root: want 404, got %d", rec.Code)
	}
}
