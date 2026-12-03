package aitmproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Lifecycle errors.
var (
	// ErrAlreadyRunning is returned when a campaign already has a live proxy.
	ErrAlreadyRunning = errors.New("aitmproxy: proxy already running for campaign")
	// ErrNotRunning is returned when no proxy is live for a campaign.
	ErrNotRunning = errors.New("aitmproxy: no proxy running for campaign")
	// ErrNilInstance is returned by Reload when the caller passes a nil new
	// instance. Fail closed: nothing about the live proxy is touched.
	ErrNilInstance = errors.New("aitmproxy: reload instance is nil")
	// ErrNoPort is returned when every port in the configured range is taken.
	ErrNoPort = errors.New("aitmproxy: no free port in the configured range")
	// ErrFrontDisabled is returned when a start requests public exposure but
	// no public HTTPS front is configured (M12 Phase F). Fail closed.
	ErrFrontDisabled = errors.New("aitmproxy: public HTTPS front is not configured")
)

// StartOptions carries the optional public exposure for one start. The zero
// value keeps the classic localhost-only behavior.
type StartOptions struct {
	// ExposeHost is the public hostname (SNI) the shared HTTPS front routes
	// to this campaign's listener. Empty means no exposure. Certificate
	// acquisition happens inside StartWithOptions: a failure rolls the whole
	// start back (no listener is left running).
	ExposeHost string
}

// Default listener host for Phase 1. The proxy runs in-process and is bound to
// localhost. Public exposure (M12 Phase F) does NOT change this: the shared
// SNI-routed HTTPS front terminates TLS and relays into these private
// listeners; the campaign listeners themselves stay localhost-only (ADR-0004).
const defaultListenHost = "127.0.0.1"

// RunState is a point-in-time view of a campaign's proxy.
type RunState struct {
	Running   bool      `json:"running"`
	Addr      string    `json:"addr,omitempty"`       // host:port the listener bound
	Port      int       `json:"port,omitempty"`       // allocated port
	StartedAt time.Time `json:"started_at,omitempty"` // when the listener came up
	Upstream  string    `json:"upstream,omitempty"`   // scheme://host:port forwarded to
	// Clone snapshot (M5 Phase 2): the login-page clone generated at start.
	CloneSnapshotHash string    `json:"clone_snapshot_hash,omitempty"`
	CloneGeneratedAt  time.Time `json:"clone_generated_at,omitempty"`
	UpstreamFetchOK   bool      `json:"upstream_fetch_ok,omitempty"`
	// Public exposure (M12 Phase F): set when the proxy is served through the
	// shared HTTPS front; front_addr is the front's bound host:port.
	ExposedHost string `json:"exposed_host,omitempty"`
	FrontAddr   string `json:"front_addr,omitempty"`
	// Running profile stamp (M14c): the app-profile snapshot the live instance
	// was compiled from (id/version/checksum, all omitted for a stampless
	// instance). The API layer compares these against the profile row to
	// derive profile_stale — the manager itself never queries the DB.
	ProfileID       string `json:"profile_id,omitempty"`
	ProfileVersion  int    `json:"profile_version,omitempty"`
	ProfileChecksum string `json:"profile_checksum,omitempty"`
}

// Manager owns the in-process AiTM proxies, one listener per campaign, with
// ports drawn from a configured range. Safe for concurrent use.
type Manager struct {
	mu         sync.Mutex
	running    map[string]*running
	minPort    int
	maxPort    int
	listenHost string
	exposer    Exposer
	logger     *slog.Logger
}

type running struct {
	inst       *Instance
	srv        *http.Server
	ln         net.Listener
	port       int
	startedAt  time.Time
	exposeHost string // non-empty when publicly exposed via the front
}

// Reload builds a servable instance out-of-band, swaps it in under m.mu
// (srv.Handler is consulted per request, so the next request after the swap
// is served by the new instance while in-flight requests finish against the
// old one), and cleans up the replaced instance's clone directory. Exposure is
// NOT a reload parameter: the running listener keeps its port and the front
// route keeps its registration, so the campaign's victim-facing surface is
// byte-identical across a reload. Changing exposure remains stop + start.
func (m *Manager) Reload(ctx context.Context, campaignID string, newInst *Instance) (RunState, error) {
	if m == nil {
		return RunState{}, ErrNotRunning
	}
	if newInst == nil {
		return RunState{}, ErrNilInstance
	}

	m.mu.Lock()
	r, ok := m.running[campaignID]
	if !ok {
		m.mu.Unlock()
		return RunState{}, ErrNotRunning
	}
	oldInst := r.inst
	r.inst = newInst
	r.srv.Handler = newInst.Handler()
	state := m.stateLocked(r)
	m.mu.Unlock()

	// The swap is committed: retire the old instance's clone directory. Any
	// failure before this point left the old proxy 100% untouched.
	oldInst.Cleanup()

	m.logger.Info("aitmproxy reloaded", "campaign", campaignID, "port", state.Port,
		"old_checksum", oldInst.ProfileStamp().Checksum, "old_version", oldInst.ProfileStamp().Version,
		"new_checksum", newInst.ProfileStamp().Checksum, "new_version", newInst.ProfileStamp().Version)
	return state, nil
}

// NewManager builds a proxy manager serving ports in [minPort, maxPort]. An
// invalid or empty range falls back to 9100–9199.
func NewManager(minPort, maxPort int, logger *slog.Logger) *Manager {
	if minPort <= 0 || maxPort <= 0 || maxPort < minPort {
		minPort, maxPort = 9100, 9199
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		running:    make(map[string]*running),
		minPort:    minPort,
		maxPort:    maxPort,
		listenHost: defaultListenHost,
		logger:     logger,
	}
}

// SetExposer wires the public HTTPS front (M12 Phase F). Without an exposer,
// exposure requests fail closed with ErrFrontDisabled.
func (m *Manager) SetExposer(e Exposer) {
	m.mu.Lock()
	m.exposer = e
	m.mu.Unlock()
}

// Start binds a free port and serves inst for campaignID until Stop. It returns
// ErrAlreadyRunning if a proxy is already live for the campaign, or ErrNoPort
// when the range is exhausted.
func (m *Manager) Start(campaignID string, inst *Instance) (RunState, error) {
	return m.StartWithOptions(context.Background(), campaignID, inst, StartOptions{})
}

// StartWithOptions is Start plus optional public exposure (StartOptions).
// With ExposeHost set, the front registers the route AFTER the internal
// listener is up; a failure there rolls the start back (Stop) so the caller
// never observes a half-started proxy. It returns ErrFrontDisabled when no
// front is configured, and wraps ErrExposeCert when the certificate cannot be
// obtained.
func (m *Manager) StartWithOptions(ctx context.Context, campaignID string, inst *Instance, opts StartOptions) (RunState, error) {
	if m == nil {
		return RunState{}, ErrNotRunning
	}
	m.mu.Lock()
	if _, ok := m.running[campaignID]; ok {
		m.mu.Unlock()
		return RunState{}, ErrAlreadyRunning
	}
	ln, port, err := m.listen()
	if err != nil {
		m.mu.Unlock()
		return RunState{}, err
	}

	srv := &http.Server{
		Handler:           inst.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	r := &running{inst: inst, srv: srv, ln: ln, port: port, startedAt: time.Now().UTC()}
	m.running[campaignID] = r
	state := m.stateLocked(r)
	m.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			m.logger.Error("aitmproxy serve ended", "campaign", campaignID, "err", err)
		}
	}()

	m.logger.Info("aitmproxy started", "campaign", campaignID, "addr", ln.Addr().String(),
		"upstream", r.inst.compiled.Upstream.Scheme+"://"+r.inst.compiled.Upstream.Host)

	// Public exposure (M12 Phase F): register the front route after the
	// internal listener is live, OUTSIDE m.mu (issuance can block for seconds).
	// A failure rolls the start back — the response is an error and nothing is
	// left running.
	if opts.ExposeHost != "" {
		if err := m.expose(ctx, campaignID, opts.ExposeHost, port); err != nil {
			return RunState{}, err
		}
		m.mu.Lock()
		st := m.stateLocked(r)
		m.mu.Unlock()
		return st, nil
	}
	return state, nil
}

// expose registers the campaign's front route. Called WITHOUT m.mu held. It
// re-checks liveness around the (possibly slow) Add so a concurrent Stop
// cannot leave a stale route behind, and rolls the whole start back on any
// failure.
func (m *Manager) expose(ctx context.Context, campaignID, host string, port int) error {
	m.mu.Lock()
	e := m.exposer
	_, alive := m.running[campaignID]
	m.mu.Unlock()
	if !alive {
		return ErrNotRunning
	}
	if e == nil {
		_ = m.Stop(ctx, campaignID)
		return ErrFrontDisabled
	}
	if err := e.Add(ctx, campaignID, host, port); err != nil {
		_ = m.Stop(ctx, campaignID)
		return err
	}
	m.mu.Lock()
	r, ok := m.running[campaignID]
	if ok {
		r.exposeHost = host
	}
	m.mu.Unlock()
	if !ok {
		// Stopped while the certificate was being obtained — undo the route.
		e.RemoveCampaign(campaignID)
		return ErrNotRunning
	}
	m.logger.Info("aitmproxy exposed", "campaign", campaignID, "host", host, "front", e.Addr())
	return nil
}

// listen scans the configured port range for a bindable port. The caller holds
// m.mu, so ports already in m.running are skipped before any syscall.
func (m *Manager) listen() (net.Listener, int, error) {
	used := make(map[int]bool, len(m.running))
	for _, r := range m.running {
		used[r.port] = true
	}
	for port := m.minPort; port <= m.maxPort; port++ {
		if used[port] {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(m.listenHost, strconv.Itoa(port)))
		if err != nil {
			continue // port busy (another process) — try the next
		}
		return ln, port, nil
	}
	return nil, 0, ErrNoPort
}

// Stop gracefully shuts down the campaign's proxy and frees its port. Returns
// ErrNotRunning if none is live.
func (m *Manager) Stop(ctx context.Context, campaignID string) error {
	if m == nil {
		return ErrNotRunning
	}
	m.mu.Lock()
	r, ok := m.running[campaignID]
	if ok {
		delete(m.running, campaignID)
	}
	m.mu.Unlock()
	if !ok {
		return ErrNotRunning
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := r.srv.Shutdown(sctx)
	// Remove the campaign's public front route (if exposed) and its generated
	// clone assets once the listener is down.
	if m.exposer != nil {
		m.exposer.RemoveCampaign(campaignID)
	}
	r.inst.Cleanup()
	m.logger.Info("aitmproxy stopped", "campaign", campaignID, "port", r.port)
	return err
}

// Status returns the campaign's proxy state; ok is false when none is live.
func (m *Manager) Status(campaignID string) (RunState, bool) {
	if m == nil {
		return RunState{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.running[campaignID]
	if !ok {
		return RunState{Running: false}, false
	}
	return m.stateLocked(r), true
}

// Running reports whether a campaign has a live proxy.
func (m *Manager) Running(campaignID string) bool {
	_, ok := m.Status(campaignID)
	return ok
}

// StopAll shuts down every live proxy (process shutdown). Best-effort.
func (m *Manager) StopAll(ctx context.Context) {
	if m == nil {
		return
	}
	m.mu.Lock()
	ids := make([]string, 0, len(m.running))
	for id := range m.running {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.Stop(ctx, id)
	}
}

// stateLocked builds a RunState from a running entry (caller holds m.mu).
func (m *Manager) stateLocked(r *running) RunState {
	up := r.inst.compiled.Upstream
	hash, generatedAt, fetchOK, _ := r.inst.CloneInfo()
	stamp := r.inst.ProfileStamp()
	return RunState{
		Running:           true,
		Addr:              r.ln.Addr().String(),
		Port:              r.port,
		StartedAt:         r.startedAt,
		Upstream:          fmt.Sprintf("%s://%s:%d", up.Scheme, up.Host, up.Port),
		CloneSnapshotHash: hash,
		CloneGeneratedAt:  generatedAt,
		UpstreamFetchOK:   fetchOK,
		ExposedHost:       r.exposeHost,
		FrontAddr:         m.exposerAddrLocked(),
		ProfileID:         stamp.ID,
		ProfileVersion:    stamp.Version,
		ProfileChecksum:   stamp.Checksum,
	}
}

// exposerAddrLocked returns the front's bound address (caller holds m.mu);
// empty when no front is wired or it never bound.
func (m *Manager) exposerAddrLocked() string {
	if m.exposer == nil {
		return ""
	}
	return m.exposer.Addr()
}
