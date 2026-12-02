package dns

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestCloudflareSetAndClearTXT(t *testing.T) {
	var mu sync.Mutex
	var authHeader, createBody, deletedID string
	created := false
	mux := http.NewServeMux()
	mux.HandleFunc("/zones", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeader = r.Header.Get("Authorization")
		mu.Unlock()
		if r.URL.Query().Get("name") != "example.com" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone1","name":"example.com"}]}`))
	})
	mux.HandleFunc("/zones/zone1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			c := created
			mu.Unlock()
			if !c {
				_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			} else {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"rec1","type":"TXT","name":"_acme-challenge.login.example.com","content":"challenge-value"}]}`))
			}
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			createBody = string(b)
			created = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec1"}}`))
		}
	})
	mux.HandleFunc("/zones/zone1/dns_records/rec1", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		deletedID = r.URL.Path
		mu.Unlock()
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec1"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cf := &Cloudflare{Token: "test-token", BaseURL: srv.URL}
	ctx := context.Background()
	name := "_acme-challenge.login.example.com"
	if err := cf.SetTXT(ctx, name, "challenge-value"); err != nil {
		t.Fatalf("SetTXT: %v", err)
	}
	mu.Lock()
	auth, body := authHeader, createBody
	mu.Unlock()
	if auth != "Bearer test-token" {
		t.Fatalf("Authorization = %q, want bearer token", auth)
	}
	if !strings.Contains(body, `"type":"TXT"`) ||
		!strings.Contains(body, `"content":"challenge-value"`) {
		t.Fatalf("create body = %s, want TXT record with the challenge content", body)
	}
	if err := cf.ClearTXT(ctx, name, "challenge-value"); err != nil {
		t.Fatalf("ClearTXT: %v", err)
	}
	mu.Lock()
	deleted := deletedID
	mu.Unlock()
	if !strings.HasSuffix(deleted, "/dns_records/rec1") {
		t.Fatalf("delete path = %q, want the record id", deleted)
	}
}

func TestCloudflareZoneExists(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/zones", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "example.com" {
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone1","name":"example.com"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cf := &Cloudflare{Token: "t", BaseURL: srv.URL}
	ctx := context.Background()

	ok, err := cf.ZoneExists(ctx, "login.example.com")
	if err != nil || !ok {
		t.Fatalf("ZoneExists(subdomain) = %v, %v; want true, nil", ok, err)
	}
	ok, err = cf.ZoneExists(ctx, "example.com")
	if err != nil || !ok {
		t.Fatalf("ZoneExists(apex) = %v, %v; want true, nil", ok, err)
	}
	ok, err = cf.ZoneExists(ctx, "unrelated.example.net")
	if err != nil || ok {
		t.Fatalf("ZoneExists(other zone) = %v, %v; want false, nil", ok, err)
	}
	if _, err := cf.ZoneExists(ctx, "not-a-hostname"); err == nil {
		t.Fatalf("ZoneExists(single label) must fail")
	}
}

func TestCloudflareEnsureA(t *testing.T) {
	var mu sync.Mutex
	var createBody string
	creates := 0
	existingA := "" // content of a pre-existing A record, "" = none
	mux := http.NewServeMux()
	mux.HandleFunc("/zones", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "example.com" {
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone1","name":"example.com"}]}`))
	})
	mux.HandleFunc("/zones/zone1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			cur := existingA
			mu.Unlock()
			if cur == "" {
				_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			} else {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"a1","type":"A","name":"login.example.com","content":"` + cur + `"}]}`))
			}
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			createBody = string(b)
			creates++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"a-new"}}`))
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cf := &Cloudflare{Token: "t", BaseURL: srv.URL}
	ctx := context.Background()
	const host = "login.example.com"

	// create
	if err := cf.EnsureA(ctx, host, "203.0.113.7"); err != nil {
		t.Fatalf("EnsureA create: %v", err)
	}
	mu.Lock()
	body, n := createBody, creates
	mu.Unlock()
	if !strings.Contains(body, `"type":"A"`) || !strings.Contains(body, `"content":"203.0.113.7"`) || strings.Contains(body, `"proxied":true`) {
		t.Fatalf("create body = %s, want unproxied A record", body)
	}
	if n != 1 {
		t.Fatalf("creates = %d, want 1", n)
	}

	// idempotent: same content already present → no second POST
	mu.Lock()
	existingA = "203.0.113.7"
	mu.Unlock()
	if err := cf.EnsureA(ctx, host, "203.0.113.7"); err != nil {
		t.Fatalf("EnsureA idempotent: %v", err)
	}
	mu.Lock()
	n = creates
	mu.Unlock()
	if n != 1 {
		t.Fatalf("creates after idempotent call = %d, want 1", n)
	}

	// refuse overwrite: a different A record exists → error, no mutation
	mu.Lock()
	existingA = "198.51.100.9"
	mu.Unlock()
	if err := cf.EnsureA(ctx, host, "203.0.113.7"); err == nil {
		t.Fatalf("EnsureA must refuse to overwrite a different A record")
	}
	mu.Lock()
	n = creates
	mu.Unlock()
	if n != 1 {
		t.Fatalf("creates after refused overwrite = %d, want 1", n)
	}

	// input validation before any HTTP traffic
	for _, bad := range []string{"not-an-ip", "::1", "203.0.113.256"} {
		if err := cf.EnsureA(ctx, host, bad); err == nil {
			t.Fatalf("EnsureA(%q) must fail", bad)
		}
	}
	mu.Lock()
	n = creates
	mu.Unlock()
	if n != 1 {
		t.Fatalf("creates after invalid inputs = %d, want 1", n)
	}
}
