package config

import (
	"strings"
	"testing"
)

// TestPublicLinkHostValidation pins the M14b PUBLIC_LINK_HOST contract: when
// set, the value must be an absolute origin (scheme + host) and a trailing
// slash is trimmed; when empty, the field stays empty and BASE_URL remains
// the link origin. DATABASE_URL is required for a successful Load.
func TestPublicLinkHostValidation(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{"empty keeps empty", "", "", false},
		{"absolute origin accepted", "https://links.example.com", "https://links.example.com", false},
		{"trailing slash trimmed", "https://links.example.com/", "https://links.example.com", false},
		{"whitespace trimmed", "  https://links.example.com  ", "https://links.example.com", false},
		{"bare host rejected", "links.example.com", "", true},
		{"path-only rejected", "/links", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DATABASE_URL", "postgres://phishforge:x@localhost:5432/postgres?sslmode=disable")
			t.Setenv("PUBLIC_LINK_HOST", tt.value)
			cfg, err := Load()
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "PUBLIC_LINK_HOST") {
					t.Fatalf("Load() err = %v, want PUBLIC_LINK_HOST validation error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() unexpected error: %v", err)
			}
			if cfg.PublicLinkHost != tt.want {
				t.Fatalf("PublicLinkHost = %q, want %q", cfg.PublicLinkHost, tt.want)
			}
		})
	}
}
