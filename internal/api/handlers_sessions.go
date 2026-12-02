package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"phishforge/internal/auth"
	"phishforge/internal/campaign"
	"phishforge/internal/capturevault"
	"phishforge/internal/crypto"
	"phishforge/internal/httpx"
)

// sessionWire is the metadata-only JSON shape of one captured session
// (OpenAPI 0.21.0 SessionSummary). Cookie VALUES never appear here.
type sessionWire struct {
	ID          uuid.UUID  `json:"id"`
	RecipientID uuid.UUID  `json:"recipient_id"`
	ContactID   *uuid.UUID `json:"contact_id,omitempty"`
	Host        string     `json:"host,omitempty"`
	CookieNames []string   `json:"cookie_names"`
	CapturedAt  string     `json:"captured_at"`
}

type sessionListWire struct {
	CampaignID uuid.UUID     `json:"campaign_id"`
	Sessions   []sessionWire `json:"sessions"`
}

// campaignSessions lists the campaign's captured AiTM sessions, metadata
// only (M12, ADR-0003): cookie names, upstream host, capture time. Decrypted
// values are released exclusively through /sessions/export. A capture_only
// tenant has no vault rows and gets an empty list.
func (s *Server) campaignSessions(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if _, err := s.campaigns.GetByID(r.Context(), s.pool, p.TenantID, id); err != nil {
		if errors.Is(err, campaign.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "campaign not found")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load campaign")
		return
	}
	sums, err := s.vaults.ListSessions(r.Context(), s.pool, p.TenantID, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load sessions")
		return
	}
	out := sessionListWire{CampaignID: id, Sessions: make([]sessionWire, 0, len(sums))}
	for _, sum := range sums {
		sw := sessionWire{
			ID:          sum.ID,
			RecipientID: sum.RecipientID,
			ContactID:   sum.ContactID,
			Host:        sum.Host,
			CookieNames: sum.CookieNames,
			CapturedAt:  sum.CapturedAt.UTC().Format(time.RFC3339),
		}
		if sw.CookieNames == nil {
			sw.CookieNames = []string{}
		}
		out.Sessions = append(out.Sessions, sw)
	}
	httpx.JSON(w, http.StatusOK, out)
}

// campaignSessionsExport renders the campaign's captured session cookies as
// a Netscape cookie jar (M12, ADR-0003). Plaintext leaves the vault ONLY
// here; the read is audited (campaign.sessions.export) BEFORE any byte is
// released. Fail closed: a nil cipher with rows present, or an unreadable
// vault row, yields 500 and no captured material.
func (s *Server) campaignSessionsExport(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if _, err := s.campaigns.GetByID(r.Context(), s.pool, p.TenantID, id); err != nil {
		if errors.Is(err, campaign.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "campaign not found")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load campaign")
		return
	}
	switch f := r.URL.Query().Get("format"); f {
	case "", "netscape":
	default:
		httpx.Problem(w, r, http.StatusBadRequest, "bad request", "unsupported export format")
		return
	}
	rows, err := s.vaults.SessionCiphertexts(r.Context(), s.pool, p.TenantID, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load vault rows")
		return
	}
	if len(rows) > 0 && s.cipher == nil {
		// Fail closed: without the master key the jar cannot be produced and
		// the platform must not pretend the export succeeded.
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "vault unavailable")
		return
	}
	jar, err := renderNetscapeJar(rows, s.cipher)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "vault row unreadable")
		return
	}
	// Audit BEFORE the first byte of captured material leaves the process: a
	// failed audit write must never release session cookies.
	if err := s.auditView(r, "campaign.sessions.export", "campaign", id.String()); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"sessions-%s.txt\"", id.String()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(jar)
}

// renderNetscapeJar decrypts each session row and renders a Netscape cookie
// jar in memory: one record per cookie, oldest capture first, cookie names
// sorted within a capture — domain TAB includeSubdomains TAB path TAB secure
// TAB expiry TAB name TAB value. Set-Cookie attributes from the capture
// drive domain/path/secure/expiry; the payload's upstream host is the
// host-only fallback (empty for engine-source rows). Session cookies without
// an expiry export 0.
func renderNetscapeJar(rows []capturevault.SessionCipher, cip *crypto.Cipher) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("# Netscape HTTP Cookie File\n")
	buf.WriteString("# Generated by PhishForge campaign session export (M12, ADR-0003).\n")
	buf.WriteString("# Contains captured session material. Handle under the engagement's authorization.\n")
	now := time.Now().UTC()
	for _, row := range rows {
		pt, err := cip.Decrypt(row.TenantID, row.PayloadEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt vault row %s: %w", row.ID, err)
		}
		var payload struct {
			Host      string            `json:"host"`
			Cookies   map[string]string `json:"cookies"`
			SetCookie []string          `json:"set_cookie"`
		}
		if err := json.Unmarshal(pt, &payload); err != nil {
			return nil, fmt.Errorf("vault row %s payload: %w", row.ID, err)
		}
		attrs := make(map[string]http.Cookie, len(payload.SetCookie))
		for _, raw := range payload.SetCookie {
			if ck, perr := http.ParseSetCookie(raw); perr == nil && ck != nil {
				attrs[ck.Name] = *ck
			}
		}
		names := make([]string, 0, len(payload.Cookies))
		for name := range payload.Cookies {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			ck, hasAttr := attrs[name]
			domain, subdomains := payload.Host, "FALSE"
			path, secure := "/", "FALSE"
			var expiry int64
			if hasAttr {
				if ck.Domain != "" {
					domain = "." + strings.TrimPrefix(ck.Domain, ".")
					subdomains = "TRUE"
				}
				if ck.Path != "" {
					path = ck.Path
				}
				if ck.Secure {
					secure = "TRUE"
				}
				switch {
				case !ck.Expires.IsZero() && ck.Expires.Unix() > 0:
					expiry = ck.Expires.Unix()
				case ck.MaxAge > 0:
					expiry = now.Add(time.Duration(ck.MaxAge) * time.Second).Unix()
				}
			}
			fmt.Fprintf(&buf, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
				jarField(domain), subdomains, jarField(path), secure,
				expiry, jarField(name), jarField(payload.Cookies[name]))
		}
	}
	return buf.Bytes(), nil
}

// jarField strips tab, CR and LF from a rendered jar field: cookie names,
// values, domains and paths are upstream-controlled and must never corrupt
// the tab-separated record structure.
func jarField(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
}
