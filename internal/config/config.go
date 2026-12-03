// Package config loads runtime configuration from the environment.
package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds process-wide settings resolved at startup.
type Config struct {
	APIAddr     string
	DatabaseURL string
	RedisAddr   string
	BaseURL     string
	// PublicLinkHost overrides the origin victim-facing tracking links are
	// built from (M14b, PUBLIC_LINK_HOST): click_url, pixel_url, QR click URLs
	// and delivery-email links. Empty keeps the historical BASE_URL origin;
	// engine callback URLs intentionally stay on BASE_URL. Loaded as an
	// absolute origin (validated in Load) with any trailing slash trimmed.
	PublicLinkHost    string
	ArtifactEncKey    string
	SendConcurrency   int
	LLMBaseURL        string
	LLMModel          string
	LLMTimeout        time.Duration
	Env               string
	EngineBinaryPath  string
	EngineMaxRestarts int
	EngineBackoff     time.Duration
	EngineDataDir     string
	// EngineHealthPollInterval is the worker's engine health heartbeat cadence.
	EngineHealthPollInterval time.Duration

	// Microsoft Graph delivery channel (all optional; missing => SMTP-only).
	LoginBaseURL      string
	GraphBaseURL      string
	GraphTenantID     string
	GraphClientID     string
	GraphClientSecret string

	// Gmail API delivery channel (all optional). The per-profile encrypted
	// secret may supply the refresh token instead of GmailRefreshToken.
	GoogleTokenURL    string
	GmailBaseURL      string
	GmailClientID     string
	GmailClientSecret string
	GmailRefreshToken string

	// SMS delivery channel (Twilio). Credentials come from the profile; only
	// the base URL + timeout are process-level.
	TwilioBaseURL string
	TwilioTimeout time.Duration

	// OSINT microservice (all optional; missing => /osint endpoints 503).
	OSINTBaseURL string
	OSINTAPIKey  string
	OSINTTimeout time.Duration

	// DNS/TLS diagnostics (domain inventory). Bounds each lookup/dial.
	DNSDiagTimeout time.Duration

	// Domain expiry roll (M8b hardening). The worker periodically rolls domains
	// whose registration has lapsed (expires_at in the past) to 'expired'.
	DomainExpiryRollInterval time.Duration
	DomainExpiryRollDisabled bool
	// DomainTLSExpiringThreshold is how close to cert expiry (NotAfter) a domain's
	// derived tls_status flips from 'valid' to 'expiring' during diagnostics.
	DomainTLSExpiringThreshold time.Duration

	// Capture vault purge (M12, ADR-0003). The worker periodically hard-deletes
	// full-capture vault rows past the tenant's credential/session retention
	// days when auto_purge is on.
	VaultPurgeInterval time.Duration
	VaultPurgeDisabled bool

	// M13d per-tenant resource quotas. Hybrid enforcement: usage is always
	// exposed through the API; QuotasEnforce (PF_QUOTAS_ENFORCE, default false)
	// gates whether create paths reject at the cap. Report-only at ship.
	QuotasEnforce bool

	// M12 Phase F: the shared public HTTPS front for the AiTM proxies — ONE
	// SNI-routed TLS listener (AITMPROXY_FRONT_ADDR) relaying into the private
	// per-campaign listeners (ADR-0004). Certificates come from Static (per-host
	// PEM files under AITMPROXY_CERT_DIR) or, when ACME_DIRECTORY_URL is set,
	// the DNS-01 ACME Issuer (requires ACME_DNS_PROVIDER=cloudflare and
	// CLOUDFLARE_API_TOKEN — startup fails closed without the token).
	AITMFrontEnabled   bool
	AITMFrontAddr      string
	AITMCertDir        string
	ACMEDirectoryURL   string
	ACMEDNSProvider    string
	CloudflareAPIToken string
	ACMEContact        []string
	// AITMFrontIP is the public IPv4 the M13c DNS automation points proxy-front
	// A records at (POST /domains/{id}/dns/proxy-record). Empty keeps that
	// endpoint fail-closed (400).
	AITMFrontIP string

	// M5 AiTM proxy: the TCP port range the in-process reverse proxies bind,
	// one listener per running campaign. AITMPROXY_PORT_RANGE is "min-max".
	AITMProxyPortMin int
	AITMProxyPortMax int
	// AITMProxyCloneDir is the base directory for per-campaign login-page clones
	// (M5 Phase 2); AITMProxyCloneTimeout bounds each upstream fetch.
	AITMProxyCloneDir     string
	AITMProxyCloneTimeout time.Duration

	// QR / quishing (M9b): on-the-fly QR-code rendering of per-recipient
	// tracking URLs. Size is the PNG edge in pixels; EC level is L|M|Q|H.
	QRSize    int
	QRECLevel string

	// M8d domain candidate discovery + registrar price comparison. Porkbun is
	// always available (public pricing API). Namecheap/Cloudflare are optional:
	// absent credentials/URL leave that adapter out of the comparison.
	RegistrarTimeout       time.Duration
	PorkbunBaseURL         string
	NamecheapBaseURL       string
	NamecheapAPIUser       string
	NamecheapAPIKey        string
	NamecheapUsername      string
	NamecheapClientIP      string
	CloudflarePricingURL   string
	CandidateMaxCandidates int
	// CandidateLLMNaming enables optional LLM-suggested candidate names (needs
	// LLM_BASE_URL). Deterministic scoring is unaffected either way.
	CandidateLLMNaming bool

	// Bounce mailbox (IMAP). Optional; missing => no bounce polling.
	IMAPHost     string
	IMAPPort     int
	IMAPUsername string
	IMAPPassword string
	IMAPMailbox  string
	IMAPUseTLS   bool
}

// Load reads configuration from environment variables, applying defaults.
// It returns an error when a required value is missing.
func Load() (Config, error) {
	c := Config{
		APIAddr:           getenv("API_ADDR", ":8080"),
		DatabaseURL:       os.Getenv("DATABASE_URL"),
		RedisAddr:         getenv("REDIS_ADDR", "localhost:6379"),
		BaseURL:           getenv("BASE_URL", "http://localhost:8080"),
		PublicLinkHost:    os.Getenv("PUBLIC_LINK_HOST"),
		ArtifactEncKey:    os.Getenv("ARTIFACT_ENC_KEY"),
		SendConcurrency:   getenvInt("SEND_CONCURRENCY", 10),
		LLMBaseURL:        os.Getenv("LLM_BASE_URL"),
		LLMModel:          getenv("LLM_MODEL", "llama3.1:8b"),
		LLMTimeout:        getenvDuration("LLM_TIMEOUT", 120*time.Second),
		Env:               getenv("APP_ENV", "dev"),
		EngineBinaryPath:  os.Getenv("ENGINE_BINARY_PATH"),
		EngineMaxRestarts: getenvInt("ENGINE_MAX_RESTARTS", 3),
		EngineBackoff:     getenvDuration("ENGINE_BACKOFF", 1*time.Second),
		EngineDataDir:     getenv("ENGINE_DATA_DIR", "data/engines"),

		EngineHealthPollInterval: getenvDuration("ENGINE_HEALTH_POLL_INTERVAL", 30*time.Second),

		LoginBaseURL:      getenv("LOGIN_BASE_URL", "https://login.microsoftonline.com"),
		GraphBaseURL:      getenv("GRAPH_BASE_URL", "https://graph.microsoft.com"),
		GraphTenantID:     os.Getenv("GRAPH_TENANT_ID"),
		GraphClientID:     os.Getenv("GRAPH_CLIENT_ID"),
		GraphClientSecret: os.Getenv("GRAPH_CLIENT_SECRET"),

		GoogleTokenURL:    getenv("GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token"),
		GmailBaseURL:      getenv("GMAIL_BASE_URL", "https://gmail.googleapis.com"),
		GmailClientID:     os.Getenv("GMAIL_CLIENT_ID"),
		GmailClientSecret: os.Getenv("GMAIL_CLIENT_SECRET"),
		GmailRefreshToken: os.Getenv("GMAIL_REFRESH_TOKEN"),

		TwilioBaseURL: getenv("TWILIO_BASE_URL", "https://api.twilio.com"),
		TwilioTimeout: getenvDuration("TWILIO_TIMEOUT", 15*time.Second),

		OSINTBaseURL: os.Getenv("OSINT_BASE_URL"),
		OSINTAPIKey:  os.Getenv("OSINT_API_KEY"),
		OSINTTimeout: getenvDuration("OSINT_TIMEOUT", 30*time.Second),

		DNSDiagTimeout: getenvDuration("DNS_DIAG_TIMEOUT", 10*time.Second),

		DomainExpiryRollInterval:   getenvDuration("DOMAIN_EXPIRY_ROLL_INTERVAL", time.Hour),
		DomainExpiryRollDisabled:   getenv("DOMAIN_EXPIRY_ROLL_DISABLED", "false") == "true",
		DomainTLSExpiringThreshold: getenvDuration("DOMAIN_TLS_EXPIRING_THRESHOLD", 30*24*time.Hour),

		VaultPurgeInterval: getenvDuration("VAULT_PURGE_INTERVAL", time.Hour),
		VaultPurgeDisabled: getenv("VAULT_PURGE_DISABLED", "false") == "true",

		QuotasEnforce: getenv("PF_QUOTAS_ENFORCE", "false") == "true",

		QRSize:    getenvInt("QR_SIZE", 256),
		QRECLevel: getenv("QR_EC_LEVEL", "M"),

		RegistrarTimeout:       getenvDuration("REGISTRAR_TIMEOUT", 15*time.Second),
		PorkbunBaseURL:         getenv("PORKBUN_BASE_URL", "https://api.porkbun.com"),
		NamecheapBaseURL:       getenv("NAMECHEAP_BASE_URL", "https://api.namecheap.com"),
		NamecheapAPIUser:       os.Getenv("NAMECHEAP_API_USER"),
		NamecheapAPIKey:        os.Getenv("NAMECHEAP_API_KEY"),
		NamecheapUsername:      os.Getenv("NAMECHEAP_USERNAME"),
		NamecheapClientIP:      os.Getenv("NAMECHEAP_CLIENT_IP"),
		CloudflarePricingURL:   os.Getenv("CLOUDFLARE_PRICING_URL"),
		CandidateMaxCandidates: getenvInt("CANDIDATE_MAX_CANDIDATES", 50),
		CandidateLLMNaming:     getenv("CANDIDATE_LLM_NAMING", "false") == "true",

		IMAPHost:     os.Getenv("IMAP_HOST"),
		IMAPPort:     getenvInt("IMAP_PORT", 993),
		IMAPUsername: os.Getenv("IMAP_USERNAME"),
		IMAPPassword: os.Getenv("IMAP_PASSWORD"),
		IMAPMailbox:  getenv("IMAP_MAILBOX", "INBOX"),
		IMAPUseTLS:   getenv("IMAP_USE_TLS", "true") == "true",
	}
	c.AITMProxyPortMin, c.AITMProxyPortMax = parsePortRange(getenv("AITMPROXY_PORT_RANGE", "9100-9199"))
	c.AITMProxyCloneDir = getenv("AITMPROXY_CLONE_DIR", "data/aitm-clones")
	c.AITMProxyCloneTimeout = getenvDuration("AITMPROXY_CLONE_TIMEOUT", 15*time.Second)
	c.AITMFrontEnabled = getenv("AITMPROXY_FRONT_ENABLED", "false") == "true"
	c.AITMFrontAddr = getenv("AITMPROXY_FRONT_ADDR", ":443")
	c.AITMCertDir = getenv("AITMPROXY_CERT_DIR", "data/aitm-certs")
	c.ACMEDirectoryURL = os.Getenv("ACME_DIRECTORY_URL")
	c.ACMEDNSProvider = getenv("ACME_DNS_PROVIDER", "cloudflare")
	c.CloudflareAPIToken = os.Getenv("CLOUDFLARE_API_TOKEN")
	c.ACMEContact = getenvList("ACME_CONTACT")
	c.AITMFrontIP = strings.TrimSpace(os.Getenv("AITMPROXY_FRONT_IP"))

	// PUBLIC_LINK_HOST (M14b): optional override for victim-facing tracking
	// links. When set it must be an absolute origin (scheme + host, e.g.
	// https://links.example.com) so the built links are usable; a trailing
	// slash is trimmed for stable concatenation.
	if c.PublicLinkHost = strings.TrimSpace(c.PublicLinkHost); c.PublicLinkHost != "" {
		u, err := url.Parse(c.PublicLinkHost)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return Config{}, fmt.Errorf("config: PUBLIC_LINK_HOST must be an absolute origin (e.g. https://links.example.com)")
		}
		c.PublicLinkHost = strings.TrimRight(c.PublicLinkHost, "/")
	}

	if c.DatabaseURL == "" {
		return Config{}, fmt.Errorf("config: DATABASE_URL is required")
	}
	return c, nil
}

// parsePortRange parses a "min-max" TCP port range. An unparseable or inverted
// range falls back to 9100–9199 so the AiTM proxy always has a usable window.
func parsePortRange(s string) (min, max int) {
	parts := strings.SplitN(s, "-", 2)
	if len(parts) == 2 {
		lo, errLo := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, errHi := strconv.Atoi(strings.TrimSpace(parts[1]))
		if errLo == nil && errHi == nil && lo > 0 && hi >= lo && hi <= 65535 {
			return lo, hi
		}
	}
	return 9100, 9199
}

func getenvInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// getenvDuration parses a duration from key. A bare integer is read as seconds
// (e.g. "120"); otherwise a Go duration string is accepted (e.g. "90s", "2m").
func getenvDuration(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n > 0 {
			return time.Duration(n) * time.Second
		}
		return def
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d
	}
	return def
}

// getenvList parses a comma-separated list (trimmed, empty items dropped).
func getenvList(key string) []string {
	raw := os.Getenv(key)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
