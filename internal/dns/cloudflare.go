package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrARecordConflict reports that EnsureA refused to touch a live A record
// pointing somewhere else (repointing live DNS is never automatic).
var ErrARecordConflict = errors.New("cloudflare: A record conflict")

// Cloudflare implements Provider against the Cloudflare API v4 with an API
// token (Bearer auth). Plain net/http — no SDK dependency. The zone is looked
// up by walking the record name's parent suffixes from most specific to least
// (e.g. login.acme.com, then acme.com); the first existing zone wins.
//
// SetTXT is create-or-idempotent (an existing TXT with identical content is
// left alone; multiple TXT records at one name are legal and untouched).
// ClearTXT deletes only records whose content matches exactly, so concurrent
// issuances for the same name never erase each other's challenge records.
// EnsureA is create-or-idempotent and REFUSES to overwrite existing A records
// with a different address (see Provider.EnsureA).
//
// Cloudflare also satisfies acme.DNSProvider (SetTXT/ClearTXT), so the same
// object drives DNS-01 certificate issuance.
type Cloudflare struct {
	// Token is a Cloudflare API token with Zone:Read + DNS:Edit on the
	// relevant zones. Required.
	Token string
	// BaseURL overrides the API root; empty defaults to
	// https://api.cloudflare.com/client/v4 (tests point it at a stub).
	BaseURL string
	// HTTP is the HTTP client; nil defaults to a 15s-timeout client.
	HTTP *http.Client
}

type cfEnvelope struct {
	Success bool            `json:"success"`
	Errors  []cfError       `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
}

func (c *Cloudflare) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (c *Cloudflare) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return "https://api.cloudflare.com/client/v4"
}

func (c *Cloudflare) do(ctx context.Context, method, path string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, body)
	if err != nil {
		return fmt.Errorf("cloudflare: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare: %s %s: %w", method, path, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("cloudflare: %s %s: read response: %w", method, path, err)
	}
	var env cfEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("cloudflare: %s %s: status %d, undecodable response", method, path, res.StatusCode)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 || !env.Success {
		msg := "unknown error"
		if len(env.Errors) > 0 {
			msg = env.Errors[0].Message
		}
		return fmt.Errorf("cloudflare: %s %s: status %d: %s", method, path, res.StatusCode, msg)
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("cloudflare: %s %s: decode result: %w", method, path, err)
		}
	}
	return nil
}

// zoneForHost resolves the Cloudflare zone covering host (a plain hostname
// such as "login.example.com" or "example.com") by probing the hostname's
// parent suffixes most-specific first. Returns found=false when the account
// manages no covering zone.
func (c *Cloudflare) zoneForHost(ctx context.Context, host string) (string, bool, error) {
	parts := strings.Split(strings.TrimSuffix(strings.ToLower(host), "."), ".")
	if len(parts) < 2 {
		return "", false, fmt.Errorf("cloudflare: %q is not a valid zoneable hostname", host)
	}
	for i := 0; i < len(parts)-1; i++ {
		candidate := strings.Join(parts[i:], ".")
		var zones []cfZone
		if err := c.do(ctx, http.MethodGet,
			"/zones?name="+url.QueryEscape(candidate), nil, &zones); err != nil {
			return "", false, err
		}
		if len(zones) > 0 {
			return zones[0].ID, true, nil
		}
	}
	return "", false, nil
}

// ZoneExists implements Provider: does the account manage the zone covering name?
func (c *Cloudflare) ZoneExists(ctx context.Context, name string) (bool, error) {
	_, found, err := c.zoneForHost(ctx, name)
	if err != nil {
		return false, err
	}
	return found, nil
}

// zoneID resolves the Cloudflare zone covering name (a record FQDN such as
// "_acme-challenge.login.acme.com"). The _acme-challenge label is stripped and
// the remaining host's parent suffixes are probed most-specific first.
func (c *Cloudflare) zoneID(ctx context.Context, name string) (string, error) {
	base := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(name), "."), "_acme-challenge.")
	zone, found, err := c.zoneForHost(ctx, base)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("cloudflare: no zone found for %s (token lacks Zone:Read, or the zone is not on this account)", name)
	}
	return zone, nil
}

// SetTXT implements Provider.
func (c *Cloudflare) SetTXT(ctx context.Context, name, value string) error {
	zone, err := c.zoneID(ctx, name)
	if err != nil {
		return err
	}
	var existing []cfRecord
	if err := c.do(ctx, http.MethodGet,
		"/zones/"+zone+"/dns_records?type=TXT&name="+url.QueryEscape(name), nil, &existing); err != nil {
		return err
	}
	for _, r := range existing {
		if r.Content == value {
			return nil // already set — idempotent
		}
	}
	body := fmt.Sprintf(`{"type":"TXT","name":%q,"content":%q,"ttl":120}`, name, value)
	var created cfRecord
	return c.do(ctx, http.MethodPost, "/zones/"+zone+"/dns_records",
		strings.NewReader(body), &created)
}

// ClearTXT implements Provider.
func (c *Cloudflare) ClearTXT(ctx context.Context, name, value string) error {
	zone, err := c.zoneID(ctx, name)
	if err != nil {
		return err
	}
	var existing []cfRecord
	if err := c.do(ctx, http.MethodGet,
		"/zones/"+zone+"/dns_records?type=TXT&name="+url.QueryEscape(name), nil, &existing); err != nil {
		return err
	}
	var firstErr error
	for _, r := range existing {
		if r.Content != value {
			continue
		}
		if err := c.do(ctx, http.MethodDelete,
			"/zones/"+zone+"/dns_records/"+url.PathEscape(r.ID), nil, nil); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// EnsureA implements Provider. The record is created pointing at ip when no A
// record exists at name; an identical existing record is a no-op; existing A
// records with a different address abort with an error and no mutation.
func (c *Cloudflare) EnsureA(ctx context.Context, name, ip string) error {
	addr := net.ParseIP(ip)
	if addr == nil || addr.To4() == nil {
		return fmt.Errorf("cloudflare: EnsureA needs a literal IPv4 address, got %q", ip)
	}
	zone, err := c.zoneID(ctx, name)
	if err != nil {
		return err
	}
	var existing []cfRecord
	if err := c.do(ctx, http.MethodGet,
		"/zones/"+zone+"/dns_records?type=A&name="+url.QueryEscape(name), nil, &existing); err != nil {
		return err
	}
	for _, r := range existing {
		if r.Content == ip {
			return nil // already pointing at the front — idempotent
		}
	}
	if len(existing) > 0 {
		return fmt.Errorf("cloudflare: %s already has an A record pointing at %s; refusing to overwrite it (delete or repoint it explicitly first): %w", name, existing[0].Content, ErrARecordConflict)
	}
	body := fmt.Sprintf(`{"type":"A","name":%q,"content":%q,"ttl":120,"proxied":false}`, name, ip)
	var created cfRecord
	return c.do(ctx, http.MethodPost, "/zones/"+zone+"/dns_records",
		strings.NewReader(body), &created)
}
