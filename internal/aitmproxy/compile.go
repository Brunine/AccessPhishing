// Package aitmproxy implements M5 Phase 1: the in-process AiTM reverse proxy
// runtime bound to a campaign's M10b application profile. It compiles a
// validated profile spec into the proxy's runtime shape (an engineconfig.Capture
// plus upstream + success-detection), serves one listener per campaign, and
// emits capture events through the orchestrator's existing names-only ingest
// boundary (source="proxy").
//
// Scope — Phase 1: form (and basic) auth capture, cookie-based session-hijack
// detection, lifecycle + a minimal placeholder landing. Clone generation,
// llm_assisted strategy, OAuth2/SAML interception, and push/custom MFA are later
// phases or declined (see docs/ADR.md).
package aitmproxy

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"phishforge/internal/engineconfig"
)

// DefaultTokenQueryKey is the victim-token query parameter stripped before
// forwarding upstream when a profile declares no proxy.token_query_key. It
// matches engineconfig's default so the whole platform speaks one token key.
const DefaultTokenQueryKey = "_pft"

// DefaultMaxBodyBytes bounds request/response body inspection when a profile
// declares no proxy.max_body_bytes (mirrors engineconfig's default).
const DefaultMaxBodyBytes int64 = 64 << 10 // 64 KiB

// Success-indicator types (docs/PROFILES/SCHEMA.md §3.3).
const (
	IndicatorCookieSet   = "cookie_set"
	IndicatorURLRedirect = "url_redirect"
	IndicatorStatusCode  = "status_code"
	IndicatorBodyRegex   = "body_regex"
)

// Indicator is one compiled session-success marker. Exactly one of the typed
// fields is meaningful per Type.
type Indicator struct {
	Type     string
	Name     string         // cookie_set: the Set-Cookie name
	Location string         // url_redirect: Location substring
	Code     int            // status_code: exact HTTP status
	Pattern  *regexp.Regexp // body_regex: compiled RE2 over a bounded body
}

// Upstream is the real login origin the proxy forwards to, derived from
// phishing_facet.login_page_url (the one URL in the schema, not a path).
type Upstream struct {
	Scheme string
	Host   string // host only, no port
	Port   int
}

// Token-capture sources (schema v2, session.token_capture[*].in). Both are
// evaluated against the SUCCESS RESPONSE (response-side token harvest).
const (
	TokenInBody   = "body"
	TokenInHeader = "header"
)

// MaxSubfilterBodyBytes caps the response size sub_filters rewriting is applied
// to; larger bodies pass through unrewritten (fail-safe passthrough).
const MaxSubfilterBodyBytes int64 = 2 << 20 // 2 MiB

// tokenCaptureMaxGroup bounds session.token_capture[*].group (0 = whole match).
const tokenCaptureMaxGroup = 8

// SubFilter is one compiled live response-rewrite rule (schema v2,
// proxy.sub_filters). It is applied in ModifyResponse to responses whose media
// type matches one of ContentTypes (default text/html), using RE2 replacement
// with $1/${name} group expansion.
type SubFilter struct {
	Match        *regexp.Regexp
	Replace      []byte
	ContentTypes []string // lowercased media types; never empty after compile
}

// TokenCaptureRule is one compiled response-side token extractor (schema v2,
// session.token_capture). In=body matches the success response body; in=header
// matches each value of the named response header. Group selects the RE2
// capture group (0 = whole match).
type TokenCaptureRule struct {
	Name   string
	In     string
	Header string
	Re     *regexp.Regexp
	Group  int
}

// Compiled is the runtime shape of a profile: everything the proxy needs to
// serve a campaign, with no further profile lookups. It is produced once from a
// schema-valid spec (InstantiateFlow already cleared the auth/MFA method).
type Compiled struct {
	// Capture is the engineconfig capture block (credential field + session
	// cookie NAME allowlists, token key, body cap). The names-only boundary is
	// enforced downstream at ingest; this only ever names fields/cookies.
	Capture engineconfig.Capture
	// LoginPath is the absolute upstream path a captured POST targets.
	LoginPath string
	// AuthMethod is the (already runtime-supported) auth method: form | basic.
	AuthMethod string
	// Upstream is the real login origin to reverse-proxy to.
	Upstream Upstream
	// SuccessIndicators are evaluated in order against the upstream response.
	SuccessIndicators []Indicator
	// SessionCookieNames are the token_locations[in=cookie] names — the shape of
	// the session material a hijack reports (names only, never values).
	SessionCookieNames []string
	// NeedsBody is true when any indicator is body_regex (the only case the
	// response body must be read for success detection).
	NeedsBody bool
	// LoginPageURL is phishing_facet.login_page_url — the real page cloned at
	// proxy start (M5 Phase 2). It is the only URL the clone fetcher ever
	// requests, and its host always equals Upstream.Host (SSRF-safe by design).
	LoginPageURL string
	// CloneStrategy is phishing_facet.clone_strategy (mirror | template |
	// llm_assisted). Phase 2 serves mirror/template via a static transform;
	// llm_assisted is runtime-unsupported (proxy start fails closed, 501).
	CloneStrategy string
	// AssetPolicy is phishing_facet.asset_policy (proxy | inline | strip) —
	// how the clone's asset references are rewritten.
	AssetPolicy string
	// Hosts is the effective hostname set the proxy answers for (schema v2):
	// the primary (Upstream.Host) first, then the declared hosts[] alternates
	// (lowercased; a duplicate of the primary or of another entry is a compile
	// error — the validator rejects duplicates at import, this is the fail-closed
	// backstop for a tampered stored row). All of them forward to the SAME single
	// upstream origin — v2 has no per-host upstreams. The alternates exist so
	// clone rewriting treats sibling-host links as internal and so the future
	// TLS exposure layer knows the name set.
	Hosts []string
	// SubFilters are the schema-v2 live response-rewrite rules
	// (proxy.sub_filters), applied in ModifyResponse — deliberately separate
	// from the static clone transform.
	SubFilters []SubFilter
	// TokenCapture are the schema-v2 response-side token extractors
	// (session.token_capture), evaluated on the success response and shipped
	// policy-blind in the session payload as "tokens" (ingest strips the
	// values from the names-only event; the vault stores the raw payload).
	TokenCapture []TokenCaptureRule
	// SchemaVersion is the profile document version compiled from (1 or 2).
	SchemaVersion int
}

// Alternates returns the declared hosts[] alternates (every effective host
// except the primary).
func (c Compiled) Alternates() []string {
	if len(c.Hosts) <= 1 {
		return nil
	}
	return c.Hosts[1:]
}

// errCompile wraps a compilation failure so the caller fails closed.
var errCompile = errors.New("aitmproxy: compile")

// Compile turns a schema-valid profile spec (the canonical map decoded from the
// stored JSON) into its runtime Compiled form. It implements the SCHEMA.md §4.1
// mapping exactly:
//
//   - auth.fields[*].upstream_field where capture:true -> Capture.CredentialFormFields
//   - mfa.totp.upstream_field (when mfa.mode=totp_field)               -> same allowlist
//   - session.token_locations[*] where in:cookie                       -> Capture.SessionCookies
//   - proxy.token_query_key / form_action_contains / max_body_bytes    -> Capture.* knobs
//   - phishing_facet.login_page_url                                    -> Upstream
//   - session.success_indicators                                       -> SuccessIndicators
//   - proxy.sub_filters (v2)                                           -> SubFilters
//   - session.token_capture (v2)                                       -> TokenCapture
//   - hosts (v2)                                                       -> Hosts (primary first)
//
// It assumes the spec already passed import validation and the runtime gate
// (InstantiateFlow); it still fails closed on any structural surprise so a
// malformed stored row can never produce a half-configured proxy.
func Compile(spec map[string]any) (Compiled, error) {
	var c Compiled
	c.SchemaVersion, _ = asInt(spec["version"])

	auth, ok := asMap(spec["auth"])
	if !ok {
		return Compiled{}, fmt.Errorf("%w: auth section missing", errCompile)
	}
	c.AuthMethod, _ = auth["method"].(string)
	c.LoginPath, _ = auth["login_path"].(string)
	if !strings.HasPrefix(c.LoginPath, "/") {
		return Compiled{}, fmt.Errorf("%w: auth.login_path must be an absolute path", errCompile)
	}

	// Credential allowlist: captured form fields, in declared order, deduped.
	seen := map[string]bool{}
	addField := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		c.Capture.CredentialFormFields = append(c.Capture.CredentialFormFields, name)
	}
	if fields, ok := asList(auth["fields"]); ok {
		for _, raw := range fields {
			f, ok := asMap(raw)
			if !ok {
				continue
			}
			capture, _ := f["capture"].(bool)
			if !capture {
				continue
			}
			up, _ := f["upstream_field"].(string)
			addField(up)
		}
	}

	// MFA TOTP joins the SAME credential mechanism when mode=totp_field.
	if mfa, ok := asMap(spec["mfa"]); ok {
		if mode, _ := mfa["mode"].(string); mode == "totp_field" {
			if totp, ok := asMap(mfa["totp"]); ok {
				up, _ := totp["upstream_field"].(string)
				addField(up)
			}
		}
	}

	// Session cookies (shape, names only).
	sess, ok := asMap(spec["session"])
	if !ok {
		return Compiled{}, fmt.Errorf("%w: session section missing", errCompile)
	}
	cookieSeen := map[string]bool{}
	if toks, ok := asList(sess["token_locations"]); ok {
		for _, raw := range toks {
			tok, ok := asMap(raw)
			if !ok {
				continue
			}
			if in, _ := tok["in"].(string); in != "cookie" {
				continue
			}
			name, _ := tok["name"].(string)
			name = strings.TrimSpace(name)
			if name == "" || cookieSeen[name] {
				continue
			}
			cookieSeen[name] = true
			c.SessionCookieNames = append(c.SessionCookieNames, name)
			c.Capture.SessionCookies = append(c.Capture.SessionCookies, name)
		}
	}

	// Success indicators (evaluated in declared order).
	inds, ok := asList(sess["success_indicators"])
	if !ok || len(inds) == 0 {
		return Compiled{}, fmt.Errorf("%w: session.success_indicators missing", errCompile)
	}
	for i, raw := range inds {
		ind, ok := asMap(raw)
		if !ok {
			return Compiled{}, fmt.Errorf("%w: success_indicators[%d] is not a mapping", errCompile, i)
		}
		typ, _ := ind["type"].(string)
		out := Indicator{Type: typ}
		switch typ {
		case IndicatorCookieSet:
			out.Name, _ = ind["name"].(string)
		case IndicatorURLRedirect:
			out.Location, _ = ind["location"].(string)
		case IndicatorStatusCode:
			out.Code, _ = asInt(ind["code"])
		case IndicatorBodyRegex:
			pat, _ := ind["pattern"].(string)
			re, err := regexp.Compile(pat)
			if err != nil {
				return Compiled{}, fmt.Errorf("%w: success_indicators[%d] bad regex: %v", errCompile, i, err)
			}
			out.Pattern = re
			c.NeedsBody = true
		default:
			return Compiled{}, fmt.Errorf("%w: success_indicators[%d] unknown type %q", errCompile, i, typ)
		}
		c.SuccessIndicators = append(c.SuccessIndicators, out)
	}

	// session.token_capture (schema v2): response-side token extractors. A
	// body rule forces the response body to be read (NeedsBody).
	if tcs, ok := asList(sess["token_capture"]); ok {
		for i, raw := range tcs {
			tc, ok := asMap(raw)
			if !ok {
				return Compiled{}, fmt.Errorf("%w: token_capture[%d] is not a mapping", errCompile, i)
			}
			rule := TokenCaptureRule{}
			rule.Name, _ = tc["name"].(string)
			rule.In, _ = tc["in"].(string)
			switch rule.In {
			case TokenInBody:
			case TokenInHeader:
				rule.Header, _ = tc["header"].(string)
				if rule.Header == "" {
					return Compiled{}, fmt.Errorf("%w: token_capture[%d] in=header requires header", errCompile, i)
				}
			default:
				return Compiled{}, fmt.Errorf("%w: token_capture[%d] in must be body|header, got %q", errCompile, i, rule.In)
			}
			pat, _ := tc["match"].(string)
			re, err := regexp.Compile(pat)
			if err != nil {
				return Compiled{}, fmt.Errorf("%w: token_capture[%d] bad regex: %v", errCompile, i, err)
			}
			rule.Re = re
			rule.Group, _ = asInt(tc["group"])
			if rule.Group < 0 || rule.Group > tokenCaptureMaxGroup {
				return Compiled{}, fmt.Errorf("%w: token_capture[%d] group %d out of range 0..%d", errCompile, i, rule.Group, tokenCaptureMaxGroup)
			}
			c.TokenCapture = append(c.TokenCapture, rule)
			if rule.In == TokenInBody {
				c.NeedsBody = true
			}
		}
	}

	// proxy.* knobs (all optional; apply engineconfig defaults).
	c.Capture.TokenQueryKey = DefaultTokenQueryKey
	c.Capture.MaxBodyBytes = DefaultMaxBodyBytes
	if proxy, ok := asMap(spec["proxy"]); ok {
		if k, ok := proxy["token_query_key"].(string); ok && k != "" {
			c.Capture.TokenQueryKey = k
		}
		if fa, ok := proxy["form_action_contains"].(string); ok {
			c.Capture.FormActionContains = fa
		}
		if mb, ok := asInt(proxy["max_body_bytes"]); ok && mb > 0 {
			c.Capture.MaxBodyBytes = int64(mb)
		}
		// proxy.sub_filters (schema v2): live response-rewrite rules.
		if sfs, ok := asList(proxy["sub_filters"]); ok {
			for i, raw := range sfs {
				sf, ok := asMap(raw)
				if !ok {
					return Compiled{}, fmt.Errorf("%w: sub_filters[%d] is not a mapping", errCompile, i)
				}
				pat, _ := sf["match"].(string)
				re, err := regexp.Compile(pat)
				if err != nil {
					return Compiled{}, fmt.Errorf("%w: sub_filters[%d] bad regex: %v", errCompile, i, err)
				}
				out := SubFilter{Match: re}
				if rep, ok := sf["replace"].(string); ok {
					out.Replace = []byte(rep)
				}
				if cts, ok := asList(sf["content_types"]); ok {
					for _, rawCT := range cts {
						ct, _ := rawCT.(string)
						ct = strings.ToLower(strings.TrimSpace(ct))
						if ct != "" && !containsStr(out.ContentTypes, ct) {
							out.ContentTypes = append(out.ContentTypes, ct)
						}
					}
				}
				if len(out.ContentTypes) == 0 {
					out.ContentTypes = []string{"text/html"}
				}
				c.SubFilters = append(c.SubFilters, out)
			}
		}
	}

	// Upstream from the phishing facet's login page URL.
	facet, ok := asMap(spec["phishing_facet"])
	if !ok {
		return Compiled{}, fmt.Errorf("%w: phishing_facet section missing", errCompile)
	}
	lpu, _ := facet["login_page_url"].(string)
	up, err := parseUpstream(lpu)
	if err != nil {
		return Compiled{}, fmt.Errorf("%w: %v", errCompile, err)
	}
	c.Upstream = up
	c.LoginPageURL = lpu
	c.CloneStrategy, _ = facet["clone_strategy"].(string)
	c.AssetPolicy, _ = facet["asset_policy"].(string)

	// hosts (schema v2): declared alternates. The upstream host is the
	// implicit primary and always leads the effective set. Compile assumes a
	// schema-valid spec; it still fails closed on structural surprises
	// (empty or duplicated entries).
	c.Hosts = []string{up.Host}
	seenHosts := map[string]bool{strings.ToLower(up.Host): true}
	if hs, ok := asList(spec["hosts"]); ok {
		for i, raw := range hs {
			h, _ := raw.(string)
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" || strings.ContainsAny(h, "/:?#") {
				return Compiled{}, fmt.Errorf("%w: hosts[%d] is not a plain hostname", errCompile, i)
			}
			if seenHosts[h] {
				return Compiled{}, fmt.Errorf("%w: hosts[%d] %q duplicates a known host", errCompile, i, h)
			}
			seenHosts[h] = true
			c.Hosts = append(c.Hosts, h)
		}
	}

	return c, nil
}

// parseUpstream derives the real origin to proxy to from an absolute http(s) URL.
func parseUpstream(raw string) (Upstream, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Upstream{}, fmt.Errorf("login_page_url parse: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return Upstream{}, fmt.Errorf("login_page_url must be an absolute http(s) URL")
	}
	port := 0
	if ps := u.Port(); ps != "" {
		p, perr := strconv.Atoi(ps)
		if perr != nil || p < 1 || p > 65535 {
			return Upstream{}, fmt.Errorf("login_page_url has an invalid port %q", ps)
		}
		port = p
	} else if u.Scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return Upstream{Scheme: u.Scheme, Host: u.Hostname(), Port: port}, nil
}

// --- generic accessors (JSON-decoded map shapes) --------------------------

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func asList(v any) ([]any, bool) {
	l, ok := v.([]any)
	return l, ok
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
	}
	return 0, false
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
