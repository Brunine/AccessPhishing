package quotas

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestResourceValid(t *testing.T) {
	if len(All) != 13 {
		t.Fatalf("All: want 13 resources, got %d", len(All))
	}
	for _, r := range All {
		if !r.Valid() {
			t.Errorf("%q should be valid", r)
		}
		// table() must not panic for any enum member, and must return a
		// non-empty identifier.
		if tbl := r.table(); tbl == "" {
			t.Errorf("%q: empty table name", r)
		}
	}
	for _, bad := range []Resource{"", "tenants", "domain_candidates", "llm_drafts", "osint_results", "Campaigns"} {
		if bad.Valid() {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestErrQuotaExceededMessage(t *testing.T) {
	err := &ErrQuotaExceeded{Resource: Campaigns, Used: 5, Limit: 5}
	want := "quota exceeded for campaigns: used 5 of 5"
	if err.Error() != want {
		t.Fatalf("message: want %q, got %q", want, err.Error())
	}
}

// --- fake db.Querier ------------------------------------------------------

type fakeRow struct {
	val int
	err error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != 1 {
		return fmt.Errorf("fakeRow: expected 1 dest, got %d", len(dest))
	}
	p, ok := dest[0].(*int)
	if !ok {
		return fmt.Errorf("fakeRow: dest is not *int")
	}
	*p = r.val
	return nil
}

type fakeQuerier struct {
	capLimit  *int // nil => no cap row (pgx.ErrNoRows)
	count     int  // live row count returned for count(*)
	capReads  int
	countRead int
	lockCalls int
	execOther int
}

func (f *fakeQuerier) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, "pg_advisory_xact_lock") {
		f.lockCalls++
	} else {
		f.execOther++
	}
	return pgconn.CommandTag{}, nil
}

func (f *fakeQuerier) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return nil, fmt.Errorf("fakeQuerier: Query not expected")
}

func (f *fakeQuerier) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "limit_value"):
		f.capReads++
		if f.capLimit == nil {
			return fakeRow{err: pgx.ErrNoRows}
		}
		return fakeRow{val: *f.capLimit}
	case strings.Contains(sql, "count(*)"):
		f.countRead++
		return fakeRow{val: f.count}
	default:
		return fakeRow{err: fmt.Errorf("fakeQuerier: unexpected query: %s", sql)}
	}
}

// panicQuerier fails the test if any method is called — used to prove the
// report-only guard does zero DB I/O.
type panicQuerier struct{ t *testing.T }

func (p panicQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	p.t.Fatal("report-only guard must not Exec")
	return pgconn.CommandTag{}, nil
}
func (p panicQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	p.t.Fatal("report-only guard must not Query")
	return nil, nil
}
func (p panicQuerier) QueryRow(context.Context, string, ...any) pgx.Row {
	p.t.Fatal("report-only guard must not QueryRow")
	return nil
}

func intPtr(n int) *int { return &n }

func TestGuardReportOnlyShortCircuit(t *testing.T) {
	g := Guard{Enforce: false}
	if err := g.Check(context.Background(), panicQuerier{t}, uuid.New(), Campaigns); err != nil {
		t.Fatalf("report-only: want nil, got %v", err)
	}
}

func TestGuardInvalidResource(t *testing.T) {
	g := Guard{Enforce: true}
	q := &fakeQuerier{}
	err := g.Check(context.Background(), q, uuid.New(), Resource("bogus"))
	if err == nil {
		t.Fatal("invalid resource: want error, got nil")
	}
	var qe *ErrQuotaExceeded
	if errors.As(err, &qe) {
		t.Fatalf("invalid resource: want plain error, got ErrQuotaExceeded")
	}
	if q.capReads != 0 || q.lockCalls != 0 {
		t.Fatalf("invalid resource must not touch the DB (capReads=%d lockCalls=%d)", q.capReads, q.lockCalls)
	}
}

func TestGuardUncappedNoLock(t *testing.T) {
	g := Guard{Enforce: true}
	q := &fakeQuerier{capLimit: nil} // no cap row
	if err := g.Check(context.Background(), q, uuid.New(), Campaigns); err != nil {
		t.Fatalf("uncapped: want nil, got %v", err)
	}
	if q.lockCalls != 0 {
		t.Fatalf("uncapped must take no advisory lock, got %d", q.lockCalls)
	}
	if q.countRead != 0 {
		t.Fatalf("uncapped must not count usage, got %d", q.countRead)
	}
}

func TestGuardUnderCap(t *testing.T) {
	g := Guard{Enforce: true}
	q := &fakeQuerier{capLimit: intPtr(10), count: 5}
	if err := g.Check(context.Background(), q, uuid.New(), Contacts); err != nil {
		t.Fatalf("under cap: want nil, got %v", err)
	}
	if q.lockCalls != 1 {
		t.Fatalf("capped path must take exactly one advisory lock, got %d", q.lockCalls)
	}
	if q.capReads != 2 {
		t.Fatalf("capped path must read the cap twice (before + under lock), got %d", q.capReads)
	}
}

func TestGuardAtCap(t *testing.T) {
	g := Guard{Enforce: true}
	q := &fakeQuerier{capLimit: intPtr(5), count: 5}
	err := g.Check(context.Background(), q, uuid.New(), Campaigns)
	var qe *ErrQuotaExceeded
	if !errors.As(err, &qe) {
		t.Fatalf("at cap: want *ErrQuotaExceeded, got %v", err)
	}
	if qe.Used != 5 || qe.Limit != 5 || qe.Resource != Campaigns {
		t.Fatalf("at cap: wrong fields %+v", qe)
	}
}

func TestGuardZeroLimitFreeze(t *testing.T) {
	g := Guard{Enforce: true}
	q := &fakeQuerier{capLimit: intPtr(0), count: 0}
	err := g.Check(context.Background(), q, uuid.New(), Domains)
	var qe *ErrQuotaExceeded
	if !errors.As(err, &qe) {
		t.Fatalf("zero-limit freeze: want *ErrQuotaExceeded, got %v", err)
	}
	if qe.Used != 0 || qe.Limit != 0 {
		t.Fatalf("zero-limit freeze: wrong fields %+v", qe)
	}
}
