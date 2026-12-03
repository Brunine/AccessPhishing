// Command api is the PhishForge orchestrator HTTP service.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"phishforge/internal/acme"
	"phishforge/internal/aitmproxy"
	"phishforge/internal/api"
	"phishforge/internal/config"
	"phishforge/internal/crypto"
	"phishforge/internal/db"
	"phishforge/internal/dns"
	"phishforge/internal/domain"
	"phishforge/internal/engine"
	"phishforge/internal/llm"
	"phishforge/internal/osintclient"
	"phishforge/internal/tasks"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("config load failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("database connect failed", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	var cipher *crypto.Cipher
	if cfg.ArtifactEncKey != "" {
		cipher, err = crypto.New(cfg.ArtifactEncKey)
		if err != nil {
			logger.Error("invalid ARTIFACT_ENC_KEY", "err", err)
			os.Exit(1)
		}
	} else {
		logger.Warn("ARTIFACT_ENC_KEY not set; sending-profile endpoints disabled")
	}

	enqueuer := tasks.NewClient(cfg.RedisAddr)
	defer enqueuer.Close()

	// Build the LLM client only when configured; keep the Deps field an untyped
	// nil interface when disabled so handlers see s.llm == nil (no typed-nil).
	var llmClient api.LLMClient
	if c := llm.New(cfg.LLMBaseURL, cfg.LLMModel, cfg.LLMTimeout); c != nil {
		llmClient = c
		logger.Info("llm enabled", "base", cfg.LLMBaseURL, "model", cfg.LLMModel)
	} else {
		logger.Warn("LLM_BASE_URL not set; /llm/generate disabled")
	}

	// Engine supervisor is wired only when a binary path is configured; a nil
	// manager leaves engine start/stop endpoints returning 503 while CRUD
	// keeps working.
	var engManager *engine.Manager
	if cfg.EngineBinaryPath != "" {
		engManager = engine.New(cfg.EngineBinaryPath, cfg.EngineMaxRestarts, cfg.EngineBackoff)
		logger.Info("engine manager enabled", "binary", cfg.EngineBinaryPath,
			"max_restarts", cfg.EngineMaxRestarts, "backoff", cfg.EngineBackoff)
	} else {
		logger.Warn("ENGINE_BINARY_PATH not set; engine start/stop disabled")
	}

	// OSINT client only when configured; untyped-nil interface when disabled so
	// handlers see s.osint == nil (no typed-nil).
	var osintClient api.OSINTClient
	if c := osintclient.New(cfg.OSINTBaseURL, cfg.OSINTAPIKey, cfg.OSINTTimeout); c != nil {
		osintClient = c
		logger.Info("osint enabled", "base", cfg.OSINTBaseURL)
	} else {
		logger.Warn("OSINT_BASE_URL not set; /osint endpoints disabled")
	}

	// Shared public HTTPS front (M12 Phase F). The certificate source is
	// explicit and fails closed at startup: ACME DNS-01 when ACME_DIRECTORY_URL
	// is set (requires the Cloudflare DNS provider + token — no token exits the
	// process), otherwise per-host static PEM files under AITMPROXY_CERT_DIR.
	// Without either source the front stays disabled and exposure requests
	// return 400 (fail closed in the handler).
	// M13c DNS automation: per-tenant provider credentials plus the
	// platform-level fallback. Needs the artifact cipher (AES-GCM at rest);
	// without it the DNS endpoints stay disabled (handlers fail closed 503),
	// mirroring the sending-profile behavior.
	var dnsCreds *dns.Credentials
	var dnsSvc *dns.Service
	if cipher != nil {
		dnsCreds = dns.NewCredentials()
		platformToken := cfg.CloudflareAPIToken
		dnsSvc = dns.NewService(dnsCreds, cipher, nil, func(provider string) (dns.Provider, bool) {
			if provider == dns.ProviderCloudflare && platformToken != "" {
				return &dns.Cloudflare{Token: platformToken}, true
			}
			return nil, false
		})
	}

	var frontCerts aitmproxy.CertSource
	if cfg.AITMFrontEnabled {
		switch {
		case cfg.ACMEDirectoryURL != "":
			if cfg.ACMEDNSProvider != "cloudflare" || cfg.CloudflareAPIToken == "" {
				logger.Error("ACME proxy certificates require ACME_DNS_PROVIDER=cloudflare and CLOUDFLARE_API_TOKEN")
				os.Exit(1)
			}
			cf := &dns.Cloudflare{Token: cfg.CloudflareAPIToken}
			platformIssuer := acme.NewIssuer(cfg.ACMEDirectoryURL, cfg.AITMCertDir, cfg.ACMEContact, cf, logger)
			// M13c: per-tenant certificate resolution — an inventory hostname is
			// issued under the OWNING tenant's credential (its own ACME account,
			// cached under CertDir/<tenantID>); hosts outside the inventory fall
			// through to the platform issuer above. Without the cipher there is
			// no per-tenant resolution, so the platform issuer stands alone.
			if dnsSvc != nil {
				frontCerts = dns.NewCertResolver(pool, domain.NewRepository(), dnsSvc, platformIssuer,
					cfg.ACMEDirectoryURL, cfg.ACMEContact, cfg.AITMCertDir, logger)
			} else {
				frontCerts = platformIssuer
			}
			logger.Info("aitm front enabled: ACME DNS-01 certificates",
				"acme_directory", cfg.ACMEDirectoryURL, "cert_dir", cfg.AITMCertDir, "front_addr", cfg.AITMFrontAddr,
				"per_tenant_resolution", dnsSvc != nil)
		default:
			if fi, err := os.Stat(cfg.AITMCertDir); err != nil || !fi.IsDir() {
				logger.Error("AITMPROXY_FRONT_ENABLED requires a certificate source: ACME_DIRECTORY_URL, or per-host .crt/.key pairs under AITMPROXY_CERT_DIR (missing)",
					"cert_dir", cfg.AITMCertDir)
				os.Exit(1)
			}
			frontCerts = &acme.Static{Dir: cfg.AITMCertDir}
			logger.Info("aitm front enabled: static certificates",
				"cert_dir", cfg.AITMCertDir, "front_addr", cfg.AITMFrontAddr)
		}
	} else {
		logger.Warn("AITMPROXY_FRONT_ENABLED not set; public HTTPS exposure disabled (proxies stay localhost-only)")
	}

	apiServer := api.NewServer(api.Deps{
		Pool:                  pool,
		BaseURL:               cfg.BaseURL,
		PublicLinkHost:        cfg.PublicLinkHost,
		Cipher:                cipher,
		Enqueuer:              enqueuer,
		LLM:                   llmClient,
		Engines:               engManager,
		OSINT:                 osintClient,
		DiagTimeout:           cfg.DNSDiagTimeout,
		QRSize:                cfg.QRSize,
		QRECLevel:             cfg.QRECLevel,
		AITMProxyPortMin:      cfg.AITMProxyPortMin,
		AITMProxyPortMax:      cfg.AITMProxyPortMax,
		AITMProxyCloneDir:     cfg.AITMProxyCloneDir,
		AITMProxyCloneTimeout: cfg.AITMProxyCloneTimeout,
		AITMFront:             frontCerts,
		AITMFrontAddr:         cfg.AITMFrontAddr,
		AITMFrontIP:           cfg.AITMFrontIP,
		DNSService:            dnsSvc,
		DNSCreds:              dnsCreds,
		TLSExpiringThreshold:  cfg.DomainTLSExpiringThreshold,
		QuotasEnforce:         cfg.QuotasEnforce,
	})
	srv := &http.Server{
		Addr:              cfg.APIAddr,
		Handler:           apiServer.Router(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("api listening", "addr", cfg.APIAddr, "env", cfg.Env)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutdown signal received")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Tear down any live AiTM proxies (dropping their front routes with them)
	// before the API server itself, then close the shared TLS front.
	apiServer.AITMProxies().StopAll(shutdownCtx)
	if front := apiServer.AITMFront(); front != nil {
		_ = front.Close()
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "err", err)
		os.Exit(1)
	}
	logger.Info("shutdown complete")
}
