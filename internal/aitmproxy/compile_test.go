package aitmproxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
	"time"

	"phishforge/internal/engineconfig"
)

// specFromJSON decodes a JSON object into the canonical map shape the proxy
// receives from the stored profile (numbers as float64, like json.Unmarshal).
func specFromJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("decode spec: %v", err)
	}
	return m
}

const baseForm = `{
  "version":1,
  "metadata":{"name":"owa"},
  "auth":{
    "login_path":"/owa/auth/logon.aspx",
    "method":"form",
    "fields":[
      {"selector":"input[name=username]","upstream_field":"username","capture":true},
      {"selector":"input[name=password]","upstream_field":"password","capture":true},
      {"selector":"input[name=flags]","upstream_field":"flags","capture":false}
    ]
  },
  "session":{
    "success_indicators":[{"type":"cookie_set","name":"cadata"}],
    "token_locations":[
      {"in":"cookie","name":"cadata"},
      {"in":"header","name":"X-Thing"}
    ]
  },
  "mfa":{"mode":"none"},
  "phishing_facet":{"login_page_url":"https://outlook.office.com/owa/auth/logon.aspx","clone_strategy":"mirror","asset_policy":"proxy"}
}`

func TestCompileMapping(t *testing.T) {
	c, err := Compile(specFromJSON(t, baseForm))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	// §4.1: capture:true upstream_field -> CredentialFormFields (order preserved,
	// non-captured field excluded).
	if got, want := c.Capture.CredentialFormFields, []string{"username", "password"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("credential fields: got %v want %v", got, want)
	}
	// §4.1: token_locations in=cookie -> SessionCookies (header excluded).
	if got, want := c.Capture.SessionCookies, []string{"cadata"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("session cookies: got %v want %v", got, want)
	}
	// proxy defaults.
	if c.Capture.TokenQueryKey != DefaultTokenQueryKey {
		t.Fatalf("token key default: got %q", c.Capture.TokenQueryKey)
	}
	if c.Capture.MaxBodyBytes != DefaultMaxBodyBytes {
		t.Fatalf("max body default: got %d", c.Capture.MaxBodyBytes)
	}
	if c.Capture.FormActionContains != "" {
		t.Fatalf("form_action_contains should be empty, got %q", c.Capture.FormActionContains)
	}
	// Upstream from phishing_facet.login_page_url (default https port 443).
	if c.Upstream != (Upstream{Scheme: "https", Host: "outlook.office.com", Port: 443}) {
		t.Fatalf("upstream: got %+v", c.Upstream)
	}
	if c.LoginPath != "/owa/auth/logon.aspx" {
		t.Fatalf("login_path: got %q", c.LoginPath)
	}
	if c.NeedsBody {
		t.Fatalf("NeedsBody should be false without a body_regex indicator")
	}
}

func TestCompileTOTPJoinsCredentialMechanism(t *testing.T) {
	spec := specFromJSON(t, `{
      "version":1,"metadata":{"name":"owa"},
      "auth":{"login_path":"/l","method":"form","fields":[
        {"selector":"input[name=u]","upstream_field":"username","capture":true}]},
      "session":{"success_indicators":[{"type":"cookie_set","name":"c"}],
        "token_locations":[{"in":"cookie","name":"c"}]},
      "mfa":{"mode":"totp_field","totp":{"selector":"input[name=otp]","upstream_field":"otp"}},
      "phishing_facet":{"login_page_url":"https://x.test/l","clone_strategy":"mirror","asset_policy":"proxy"}
    }`)
	c, err := Compile(spec)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	got := append([]string(nil), c.Capture.CredentialFormFields...)
	sort.Strings(got)
	if want := []string{"otp", "username"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("totp should join credential allowlist: got %v want %v", got, want)
	}
}

func TestCompileProxyKnobsAndUpstreamPort(t *testing.T) {
	spec := specFromJSON(t, `{
      "version":1,"metadata":{"name":"x"},
      "auth":{"login_path":"/signin","method":"form","fields":[
        {"selector":"input[name=u]","upstream_field":"u","capture":true}]},
      "session":{"success_indicators":[{"type":"status_code","code":302}],
        "token_locations":[{"in":"cookie","name":"sid"}]},
      "mfa":{"mode":"none"},
      "phishing_facet":{"login_page_url":"http://portal.test:8443/signin","clone_strategy":"mirror","asset_policy":"proxy"},
      "proxy":{"token_query_key":"tok","form_action_contains":"signin","max_body_bytes":1024}
    }`)
	c, err := Compile(spec)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if c.Capture.TokenQueryKey != "tok" {
		t.Fatalf("token key: got %q", c.Capture.TokenQueryKey)
	}
	if c.Capture.FormActionContains != "signin" {
		t.Fatalf("form_action_contains: got %q", c.Capture.FormActionContains)
	}
	if c.Capture.MaxBodyBytes != 1024 {
		t.Fatalf("max body: got %d", c.Capture.MaxBodyBytes)
	}
	if c.Upstream != (Upstream{Scheme: "http", Host: "portal.test", Port: 8443}) {
		t.Fatalf("upstream: got %+v", c.Upstream)
	}
}

func TestCompileFailsClosed(t *testing.T) {
	cases := map[string]string{
		"bad login_page_url": `{"version":1,"metadata":{"name":"x"},
          "auth":{"login_path":"/l","method":"form","fields":[{"selector":"input[name=u]","upstream_field":"u","capture":true}]},
          "session":{"success_indicators":[{"type":"cookie_set","name":"c"}],"token_locations":[{"in":"cookie","name":"c"}]},
          "mfa":{"mode":"none"},
          "phishing_facet":{"login_page_url":"not-a-url","clone_strategy":"mirror","asset_policy":"proxy"}}`,
		"no success indicators": `{"version":1,"metadata":{"name":"x"},
          "auth":{"login_path":"/l","method":"form","fields":[{"selector":"input[name=u]","upstream_field":"u","capture":true}]},
          "session":{"success_indicators":[],"token_locations":[{"in":"cookie","name":"c"}]},
          "mfa":{"mode":"none"},
          "phishing_facet":{"login_page_url":"https://x.test/","clone_strategy":"mirror","asset_policy":"proxy"}}`,
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Compile(specFromJSON(t, s)); err == nil {
				t.Fatalf("expected compile to fail closed for %s", name)
			}
		})
	}
}

// --- token stripping ------------------------------------------------------

func TestTakeTokenStrips(t *testing.T) {
	in := NewInstanceFromCompiled(Compiled{Capture: engineconfig.Capture{TokenQueryKey: "_pft"}}, nil, nil, nil, ProfileStamp{})
	req := httptest.NewRequest(http.MethodGet, "/x?_pft=abc123&foo=1&bar=2", nil)
	tok := in.takeToken(req)
	if tok != "abc123" {
		t.Fatalf("token: got %q want abc123", tok)
	}
	q := req.URL.Query()
	if q.Has("_pft") {
		t.Fatalf("token param should be stripped, raw=%q", req.URL.RawQuery)
	}
	if q.Get("foo") != "1" || q.Get("bar") != "2" {
		t.Fatalf("other params must survive, raw=%q", req.URL.RawQuery)
	}
}

// --- success-indicator evaluation matrix ----------------------------------

type fakeSink struct {
	calls []sinkCall
}

type sinkCall struct {
	kind       string
	token      string
	payload    map[string]any
	provenance map[string]any
}

func (f *fakeSink) Capture(_ context.Context, kind, token string, payload, provenance map[string]any, _ time.Time) {
	f.calls = append(f.calls, sinkCall{kind: kind, token: token, payload: payload, provenance: provenance})
}

// respWith builds a response carrying a token in its request context (as the
// capture middleware would set), plus the given status/headers.
func respWith(status int, header http.Header) *http.Response {
	req := httptest.NewRequest(http.MethodPost, "/owa/auth/logon.aspx", nil)
	req = req.WithContext(context.WithValue(req.Context(), tokenKey{}, "victim-tok"))
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Request: req}
}

func TestSuccessIndicatorMatrix(t *testing.T) {
	cookieComp := Compiled{
		SuccessIndicators:  []Indicator{{Type: IndicatorCookieSet, Name: "cadata"}},
		SessionCookieNames: []string{"cadata"},
		Upstream:           Upstream{Scheme: "https", Host: "outlook.office.com", Port: 443},
	}
	statusComp := Compiled{
		SuccessIndicators:  []Indicator{{Type: IndicatorStatusCode, Code: 302}},
		SessionCookieNames: []string{"cadata"},
		Upstream:           Upstream{Scheme: "https", Host: "h", Port: 443},
	}
	redirComp := Compiled{
		SuccessIndicators:  []Indicator{{Type: IndicatorURLRedirect, Location: "/owa/"}},
		SessionCookieNames: []string{"cadata"},
		Upstream:           Upstream{Scheme: "https", Host: "h", Port: 443},
	}

	t.Run("cookie_set fires with cookie values (ADR-0003 wire contract)", func(t *testing.T) {
		sink := &fakeSink{}
		in := NewInstanceFromCompiled(cookieComp, sink, nil, nil, ProfileStamp{})
		h := http.Header{}
		h.Add("Set-Cookie", "cadata=SECRETVALUE; Path=/; HttpOnly")
		_ = in.modifyResponse(respWith(200, h))
		if len(sink.calls) != 1 {
			t.Fatalf("want 1 session event, got %d", len(sink.calls))
		}
		call := sink.calls[0]
		if call.kind != KindSession || call.token != "victim-tok" {
			t.Fatalf("unexpected call: %+v", call)
		}
		// ADR-0003 reverses the proxy-side names-only boundary: the proxy ships
		// cookie VALUES plus the raw Set-Cookie headers so ingest can vault the
		// raw payload; sanitizeEnginePayload strips the values at ingest for
		// capture_only tenants (the integration suite covers that boundary).
		cookies, _ := call.payload["cookies"].(map[string]string)
		if cookies["cadata"] != "SECRETVALUE" || len(cookies) != 1 {
			t.Fatalf("capture wire must carry cookie values, got %+v", call.payload)
		}
		raws, _ := call.payload["set_cookie"].([]string)
		if len(raws) != 1 || raws[0] != "cadata=SECRETVALUE; Path=/; HttpOnly" {
			t.Fatalf("raw Set-Cookie header must ship for the vault, got %v", call.payload["set_cookie"])
		}
		if call.payload["host"] != "outlook.office.com" {
			t.Fatalf("host should be the non-secret upstream host, got %v", call.payload["host"])
		}
	})

	t.Run("status_code fires", func(t *testing.T) {
		sink := &fakeSink{}
		in := NewInstanceFromCompiled(statusComp, sink, nil, nil, ProfileStamp{})
		_ = in.modifyResponse(respWith(302, nil))
		if len(sink.calls) != 1 {
			t.Fatalf("status indicator should fire, got %d calls", len(sink.calls))
		}
	})

	t.Run("url_redirect fires on Location substring", func(t *testing.T) {
		sink := &fakeSink{}
		in := NewInstanceFromCompiled(redirComp, sink, nil, nil, ProfileStamp{})
		h := http.Header{}
		h.Set("Location", "https://outlook.office.com/owa/#path")
		_ = in.modifyResponse(respWith(302, h))
		if len(sink.calls) != 1 {
			t.Fatalf("redirect indicator should fire, got %d calls", len(sink.calls))
		}
	})

	t.Run("no match -> no event", func(t *testing.T) {
		sink := &fakeSink{}
		in := NewInstanceFromCompiled(cookieComp, sink, nil, nil, ProfileStamp{})
		h := http.Header{}
		h.Add("Set-Cookie", "unrelated=1")
		_ = in.modifyResponse(respWith(200, h))
		if len(sink.calls) != 0 {
			t.Fatalf("no indicator should fire, got %d calls", len(sink.calls))
		}
	})

	t.Run("no token -> no event even on success", func(t *testing.T) {
		sink := &fakeSink{}
		in := NewInstanceFromCompiled(cookieComp, sink, nil, nil, ProfileStamp{})
		req := httptest.NewRequest(http.MethodPost, "/owa/auth/logon.aspx", nil) // no token in ctx
		h := http.Header{}
		h.Add("Set-Cookie", "cadata=x")
		_ = in.modifyResponse(&http.Response{StatusCode: 200, Header: h, Request: req})
		if len(sink.calls) != 0 {
			t.Fatalf("missing token must suppress capture, got %d calls", len(sink.calls))
		}
	})
}

// --- schema v2 compilation (SCHEMA.md §10) ---

// v2Form extends baseForm with every v2-only surface: hosts alternates,
// proxy.sub_filters, and session.token_capture (body + header rules).
const v2Form = `{
  "version":2,
  "metadata":{"name":"owa-v2"},
  "auth":{
    "login_path":"/owa/auth/logon.aspx",
    "method":"form",
    "fields":[
      {"selector":"input[name=username]","upstream_field":"username","capture":true},
      {"selector":"input[name=password]","upstream_field":"password","capture":true}
    ]
  },
  "session":{
    "success_indicators":[{"type":"cookie_set","name":"cadata"}],
    "token_locations":[{"in":"cookie","name":"cadata"}],
    "token_capture":[
      {"name":"csrf_token","in":"body","match":"csrf=([A-Za-z0-9-]+)","group":1},
      {"name":"request_id","in":"header","header":"X-Request-Id","match":"REQ-([A-Za-z0-9-]+)","group":1}
    ]
  },
  "mfa":{"mode":"none"},
  "phishing_facet":{"login_page_url":"https://outlook.office.com/owa/auth/logon.aspx","clone_strategy":"mirror","asset_policy":"proxy"},
  "proxy":{"token_query_key":"_pft","sub_filters":[{"match":"acme\\.example\\.com","replace":"tenant.example.com","content_types":["text/html","application/json"]}]},
  "hosts":["mail.example.com","ALT.example.com"]
}`

// TestCompileV2 pins the v2 mapping: hosts (primary first, alternates
// lowercased and duplicate-free), sub_filters (compiled RE2 + lowercased
// content types),
// token_capture rules (group/header), and NeedsBody forced by a body rule.
func TestCompileV2(t *testing.T) {
	c, err := Compile(specFromJSON(t, v2Form))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if c.SchemaVersion != 2 {
		t.Fatalf("SchemaVersion: want 2, got %d", c.SchemaVersion)
	}
	wantHosts := []string{"outlook.office.com", "mail.example.com", "alt.example.com"}
	if !reflect.DeepEqual(c.Hosts, wantHosts) {
		t.Fatalf("Hosts: want %v, got %v", wantHosts, c.Hosts)
	}
	if alt := c.Alternates(); !reflect.DeepEqual(alt, []string{"mail.example.com", "alt.example.com"}) {
		t.Fatalf("Alternates: want [mail.example.com alt.example.com], got %v", alt)
	}
	if len(c.SubFilters) != 1 {
		t.Fatalf("SubFilters: want 1, got %d", len(c.SubFilters))
	}
	sf := c.SubFilters[0]
	if sf.Match == nil || sf.Match.String() != `acme\.example\.com` {
		t.Fatalf("SubFilters[0].Match: got %v", sf.Match)
	}
	if string(sf.Replace) != "tenant.example.com" {
		t.Fatalf("SubFilters[0].Replace: got %q", string(sf.Replace))
	}
	if !reflect.DeepEqual(sf.ContentTypes, []string{"text/html", "application/json"}) {
		t.Fatalf("SubFilters[0].ContentTypes: got %v", sf.ContentTypes)
	}
	if len(c.TokenCapture) != 2 {
		t.Fatalf("TokenCapture: want 2, got %d", len(c.TokenCapture))
	}
	tc0, tc1 := c.TokenCapture[0], c.TokenCapture[1]
	if tc0.Name != "csrf_token" || tc0.In != TokenInBody || tc0.Group != 1 || tc0.Re == nil {
		t.Fatalf("TokenCapture[0]: got %+v", tc0)
	}
	if tc1.Name != "request_id" || tc1.In != TokenInHeader || tc1.Header != "X-Request-Id" || tc1.Group != 1 || tc1.Re == nil {
		t.Fatalf("TokenCapture[1]: got %+v", tc1)
	}
	if !c.NeedsBody {
		t.Fatalf("a body token_capture rule must force NeedsBody")
	}
}

// TestCompileV2FailClosed proves Compile refuses every malformed v2 token
// capture rule instead of producing a half-configured proxy.
func TestCompileV2FailClosed(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(m map[string]any)
	}{
		{"header-rule-without-header", func(m map[string]any) {
			m["session"].(map[string]any)["token_capture"] = []any{
				map[string]any{"name": "rid", "in": "header", "match": "x"},
			}
		}},
		{"bad-regex", func(m map[string]any) {
			m["session"].(map[string]any)["token_capture"] = []any{
				map[string]any{"name": "b", "in": "body", "match": "[a-"},
			}
		}},
		{"group-out-of-range", func(m map[string]any) {
			m["session"].(map[string]any)["token_capture"] = []any{
				map[string]any{"name": "g", "in": "body", "match": "x", "group": 9.0},
			}
		}},
		{"bad-in", func(m map[string]any) {
			m["session"].(map[string]any)["token_capture"] = []any{
				map[string]any{"name": "q", "in": "query", "match": "x"},
			}
		}},
		{"duplicate-host", func(m map[string]any) {
			m["hosts"] = []any{"mail.example.com", "MAIL.example.com"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := specFromJSON(t, v2Form)
			tc.mutate(m)
			if _, err := Compile(m); err == nil {
				t.Fatalf("compile must fail closed on %s", tc.name)
			}
		})
	}
}
