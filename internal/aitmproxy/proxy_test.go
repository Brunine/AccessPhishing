package aitmproxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// statusHandler is a capture sink-free tracking stand-in that answers a
// distinctive status so tests can prove the injected handler — not the
// upstream passthrough — served the request.
func statusHandler(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
	})
}

// TestHandlerServesInjectedTracking pins the M14b routing contract: when a
// tracking handler is injected, /t/* and /px/* are served by it on the proxy
// host (mounted before the "/" catch-all), while every other path still
// reaches the upstream passthrough. With no tracking injected, /t/ and /px/
// stay on the catch-all and keep the proxy's fail-closed/upstream behavior.
func TestHandlerServesInjectedTracking(t *testing.T) {
	comp := Compiled{
		Upstream:      Upstream{Scheme: "http", Host: "127.0.0.1", Port: 1}, // closed port
		CloneStrategy: "mirror",
		AssetPolicy:   "proxy",
	}

	t.Run("injected tracking serves /t/ and /px/ before the catch-all", func(t *testing.T) {
		in := NewInstanceFromCompiled(comp, nil, nil, statusHandler(http.StatusTeapot), ProfileStamp{})
		h := in.Handler()

		for _, path := range []string{"/t/abc123", "/px/abc123", "/t/", "/px/"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusTeapot {
				t.Fatalf("%s must be served by the injected tracking handler, got %d", path, rec.Code)
			}
		}

		// Other paths are unaffected and still reach the upstream passthrough
		// (closed port -> the reverse proxy's 502, not the injected status).
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/somewhere", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("non-tracking path must still proxy upstream, got %d", rec.Code)
		}
	})

	t.Run("nil tracking keeps /t/ and /px/ on the catch-all", func(t *testing.T) {
		in := NewInstanceFromCompiled(comp, nil, nil, nil, ProfileStamp{})
		h := in.Handler()

		for _, path := range []string{"/t/abc123", "/px/abc123"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			// Closed upstream -> the reverse proxy ErrorHandler's 502. The
			// important assertion is that it is NOT the injected 418.
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("%s without tracking must hit the upstream passthrough (502), got %d", path, rec.Code)
			}
		}
	})
}

// TestHandlerTrackingHealthUnaffected proves the health endpoint keeps working
// alongside the injected tracking mounts.
func TestHandlerTrackingHealthUnaffected(t *testing.T) {
	comp := Compiled{
		Upstream:      Upstream{Scheme: "http", Host: "127.0.0.1", Port: 1},
		CloneStrategy: "mirror",
		AssetPolicy:   "proxy",
	}
	in := NewInstanceFromCompiled(comp, nil, nil, statusHandler(http.StatusTeapot), ProfileStamp{})
	rec := httptest.NewRecorder()
	in.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, HealthPath, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("health must be unaffected by tracking mounts, got %d %s", rec.Code, rec.Body.String())
	}
}
