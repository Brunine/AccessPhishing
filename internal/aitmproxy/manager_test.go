package aitmproxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stampedInstance builds a live, clone-ready instance for the manager tests: a
// mirror clone of a fresh upstream serving loginPath, stamped with a
// caller-chosen ProfileStamp and generated from its own base directory (never
// shared with another instance, mirroring the API layer's per-reload staging).
// Each call starts its own upstream whose page body is `page`, so tests can
// observe exactly which snapshot the live listener is serving.
func stampedInstance(t *testing.T, loginPath, page string, stamp ProfileStamp, camp string) *Instance {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(up.Close)

	comp := compiledForUpstream(t, up.URL, loginPath)
	inst := NewInstanceFromCompiled(comp, nil, nil, nil, stamp)
	if err := inst.GenerateClone(context.Background(), &http.Client{}, t.TempDir(), camp); err != nil {
		t.Fatalf("generate clone: %v", err)
	}
	return inst
}

// fetchLive issues one GET against the live listener address recorded in the
// campaign's RunState and returns the response code and body.
func fetchLive(t *testing.T, m *Manager, camp, path string) (int, string) {
	t.Helper()
	st, ok := m.Status(camp)
	if !ok {
		t.Fatalf("%s: proxy not running", camp)
	}
	resp, err := http.Get("http://" + st.Addr + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(body)
}

// stubExposer records front route changes so tests can assert the reload keeps
// the live campaign's front registration untouched.
type stubExposer struct {
	added   map[string]string // campaign -> host
	removed []string
	addr    string
}

func (e *stubExposer) Add(ctx context.Context, campaignID, host string, port int) error {
	if e.added == nil {
		e.added = map[string]string{}
	}
	e.added[campaignID] = host
	return nil
}

func (e *stubExposer) RemoveCampaign(campaignID string) int {
	e.removed = append(e.removed, campaignID)
	return 1
}

func (e *stubExposer) Addr() string { return e.addr }

func TestInstanceStampPropagatesToRunState(t *testing.T) {
	m := NewManager(0, 0, nil) // fallback range 9100-9199
	stamp := ProfileStamp{ID: "11111111-1111-1111-1111-111111111111", Version: 4, Checksum: "cafe01"}
	inst := stampedInstance(t, "/logon", "SNAPSHOT", stamp, "camp")

	if _, err := m.Start("camp", inst); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = m.Stop(context.Background(), "camp") }()

	state, ok := m.Status("camp")
	if !ok {
		t.Fatal("expected live proxy")
	}
	if state.ProfileID != stamp.ID || state.ProfileVersion != stamp.Version || state.ProfileChecksum != stamp.Checksum {
		t.Fatalf("RunState stamp mismatch: id=%q version=%d checksum=%q",
			state.ProfileID, state.ProfileVersion, state.ProfileChecksum)
	}
}

func TestReloadSwapsSnapshotUnderSameListener(t *testing.T) {
	m := NewManager(0, 0, nil)
	oldStamp := ProfileStamp{ID: "p-old", Version: 1, Checksum: "old-checksum"}
	newStamp := ProfileStamp{ID: "p-new", Version: 2, Checksum: "new-checksum"}

	if _, err := m.Start("camp", stampedInstance(t, "/logon", "SNAPSHOT-V1", oldStamp, "camp")); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = m.Stop(context.Background(), "camp") }()

	before, _ := m.Status("camp")
	if code, body := fetchLive(t, m, "camp", "/"); code != http.StatusOK || !strings.Contains(body, "SNAPSHOT-V1") {
		t.Fatalf("pre-reload: want 200 SNAPSHOT-V1, got %d %q", code, body)
	}

	if _, err := m.Reload(context.Background(), "camp", stampedInstance(t, "/logon", "SNAPSHOT-V2", newStamp, "camp")); err != nil {
		t.Fatalf("reload: %v", err)
	}

	// The listener survives the swap byte-identical: same addr, same port, and
	// started_at unchanged (exposure is not a reload parameter).
	after, _ := m.Status("camp")
	if after.Addr != before.Addr || after.Port != before.Port || !after.StartedAt.Equal(before.StartedAt) {
		t.Fatalf("reload must keep the listener: before=%+v after=%+v", before, after)
	}
	if after.ProfileChecksum != "new-checksum" || after.ProfileVersion != 2 || after.ProfileID != "p-new" {
		t.Fatalf("RunState must report the new stamp: %+v", after)
	}
	// The next request after the swap is served by the NEW snapshot (and the
	// old snapshot is unreachable through the live listener).
	if code, body := fetchLive(t, m, "camp", "/"); code != http.StatusOK || !strings.Contains(body, "SNAPSHOT-V2") || strings.Contains(body, "SNAPSHOT-V1") {
		t.Fatalf("post-reload: want only SNAPSHOT-V2, got %d %q", code, body)
	}
}

func TestReloadKeepsFrontRouteAndExposure(t *testing.T) {
	m := NewManager(0, 0, nil)
	ex := &stubExposer{addr: "127.0.0.1:9443"}
	m.SetExposer(ex)

	if _, err := m.StartWithOptions(context.Background(), "camp",
		stampedInstance(t, "/logon", "V1", ProfileStamp{Version: 1, Checksum: "c1"}, "camp"),
		StartOptions{ExposeHost: "login.example.com"}); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = m.Stop(context.Background(), "camp") }()

	if _, err := m.Reload(context.Background(), "camp",
		stampedInstance(t, "/logon", "V2", ProfileStamp{Version: 2, Checksum: "c2"}, "camp")); err != nil {
		t.Fatalf("reload: %v", err)
	}

	state, _ := m.Status("camp")
	if state.ExposedHost != "login.example.com" || state.FrontAddr != "127.0.0.1:9443" {
		t.Fatalf("exposure must survive a reload: exposed_host=%q front_addr=%q", state.ExposedHost, state.FrontAddr)
	}
	for _, id := range ex.removed {
		if id == "camp" {
			t.Fatal("reload must not remove the live campaign's front route")
		}
	}
	if ex.added["camp"] != "login.example.com" {
		t.Fatalf("front route not registered as expected: %v", ex.added)
	}
}

func TestReloadRetiresOldCloneDir(t *testing.T) {
	m := NewManager(0, 0, nil)

	// Build the old instance against a KNOWN base dir so the test can observe
	// the retirement of its clone assets after the swap.
	oldBase := t.TempDir()
	upOld := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("V1"))
	}))
	defer upOld.Close()
	oldInst := NewInstanceFromCompiled(compiledForUpstream(t, upOld.URL, "/logon"), nil, nil, nil,
		ProfileStamp{ID: "p-old", Version: 1, Checksum: "c1"})
	if err := oldInst.GenerateClone(context.Background(), &http.Client{}, oldBase, "camp"); err != nil {
		t.Fatalf("generate clone (old): %v", err)
	}
	if _, err := m.Start("camp", oldInst); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = m.Stop(context.Background(), "camp") }()

	if _, err := m.Reload(context.Background(), "camp",
		stampedInstance(t, "/logon", "V2", ProfileStamp{ID: "p-new", Version: 2, Checksum: "c2"}, "camp")); err != nil {
		t.Fatalf("reload: %v", err)
	}

	// The swap is committed: the replaced instance's clone directory is gone.
	if _, err := os.Stat(filepath.Join(oldBase, "camp")); !os.IsNotExist(err) {
		t.Fatalf("old clone dir must be removed after the swap: %v", err)
	}
	// The new instance keeps serving from its own (private) directory.
	if code, body := fetchLive(t, m, "camp", "/"); code != http.StatusOK || !strings.Contains(body, "V2") {
		t.Fatalf("new snapshot must serve after the swap: got %d %q", code, body)
	}
}

func TestReloadFailClosedBuildFailureLeavesOldProxy(t *testing.T) {
	m := NewManager(0, 0, nil)
	oldStamp := ProfileStamp{ID: "p-old", Version: 1, Checksum: "c1"}
	if _, err := m.Start("camp", stampedInstance(t, "/logon", "V1", oldStamp, "camp")); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = m.Stop(context.Background(), "camp") }()

	// A replacement whose upstream fetch fails must fail closed BEFORE Reload
	// is ever called: the live proxy keeps serving the old snapshot untouched.
	bad := NewInstanceFromCompiled(compiledForUpstream(t, "http://127.0.0.1:1", "/logon"), nil, nil, nil,
		ProfileStamp{ID: "p-new", Version: 2, Checksum: "c2"})
	if err := bad.GenerateClone(context.Background(), &http.Client{}, t.TempDir(), "camp"); !errors.Is(err, ErrUpstreamFetch) {
		t.Fatalf("closed upstream must fail closed, got %v", err)
	}

	if code, body := fetchLive(t, m, "camp", "/"); code != http.StatusOK || !strings.Contains(body, "V1") {
		t.Fatalf("failed build must not disturb the live proxy: got %d %q", code, body)
	}
	state, _ := m.Status("camp")
	if state.ProfileChecksum != "c1" || state.ProfileVersion != 1 {
		t.Fatalf("old stamp must survive a failed build: %+v", state)
	}

	// Reload guards: a nil instance and an unknown campaign both fail closed.
	if _, err := m.Reload(context.Background(), "camp", nil); !errors.Is(err, ErrNilInstance) {
		t.Fatalf("nil instance must be refused, got %v", err)
	}
	if _, err := m.Reload(context.Background(), "ghost",
		stampedInstance(t, "/logon", "X", ProfileStamp{}, "ghost")); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("unknown campaign must be ErrNotRunning, got %v", err)
	}
	if code, body := fetchLive(t, m, "camp", "/"); code != http.StatusOK || !strings.Contains(body, "V1") {
		t.Fatalf("guarded reloads must leave the live proxy alone: got %d %q", code, body)
	}
}
