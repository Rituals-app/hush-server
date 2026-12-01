package api

// Rituals fork: the native-DM guard (wave 2 §1.6) and the startup count of
// DM guilds between Rituals seats (sensitive-review check 7). The DB tests
// run against TEST_DATABASE_URL (skipped when unset) with synthetic users.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/hushhq/hush-server/internal/db"
)

func ritualsDMRequest(callerID, otherID string) *http.Request {
	body, _ := json.Marshal(map[string]string{"otherUserId": otherID})
	r := httptest.NewRequest(http.MethodPost, "/dm", bytes.NewReader(body))
	return r.WithContext(withUserID(r.Context(), callerID))
}

func ritualsExpectUserNotFound(t *testing.T, w *httptest.ResponseRecorder, what string) {
	t.Helper()
	var body map[string]string
	if w.Code != http.StatusNotFound || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
		len(body) != 1 || body["error"] != "user not found" {
		t.Fatalf("%s: got %d %s, want 404 {\"error\":\"user not found\"}", what, w.Code, w.Body.String())
	}
}

// No database: Rituals mode refuses any pair, even a well-formed one;
// outside Rituals mode the hook allows everything and writes nothing.
func TestRitualsAllowDMRefusesInRitualsMode(t *testing.T) {
	ritualsCurrent.Store(nil)
	w := httptest.NewRecorder()
	if !ritualsAllowDM(w, ritualsDMRequest("a", "b"), "a", "b") || w.Body.Len() != 0 {
		t.Fatalf("upstream mode: refused or wrote %q", w.Body.String())
	}

	ritualsCurrent.Store(&ritualsRuntime{})
	defer ritualsCurrent.Store(nil)
	for _, other := range []string{"8a6e0804-2bd0-4672-b79a-d07b5b5e8fbb", "not-a-uuid", ""} {
		w := httptest.NewRecorder()
		if ritualsAllowDM(w, ritualsDMRequest("caller", other), "caller", other) {
			t.Fatalf("rituals mode allowed a DM to %q", other)
		}
		ritualsExpectUserNotFound(t, w, "hook "+other)
	}
}

// POST /api/guilds/dm, the one route that creates or opens a native DM:
// two people who share a Space are refused in Rituals mode, both for a new
// DM and for one made earlier; outside Rituals mode the same calls create
// and then find the DM (upstream behaviour). The refusal writes nothing.
func TestRitualsCreateOrFindDMRefusedDB(t *testing.T) {
	pool, cleanup := db.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()
	s := newRitualsTestSpace(t, pool) // alice and bob share this Space
	h := &discoverHandler{store: pool}
	carol := s.user(t)
	dmCount := func() int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM servers s JOIN server_members m ON m.server_id = s.id
			WHERE s.is_dm AND m.user_id = ANY($1::uuid[])`, []string{s.alice, s.bob, carol}).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	post := func(caller, other string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.createOrFindDM(w, ritualsDMRequest(caller, other))
		return w
	}

	ritualsCurrent.Store(s.rt)
	ritualsExpectUserNotFound(t, post(s.alice, s.bob), "shared space, new DM")
	ritualsExpectUserNotFound(t, post(s.bob, s.alice), "shared space, reversed")
	ritualsExpectUserNotFound(t, post(s.alice, carol), "no shared space")
	ritualsExpectUserNotFound(t, post(s.alice, "not-a-uuid"), "unknown user")
	if n := dmCount(); n != 0 {
		t.Fatalf("a refused call made %d DM guild member rows", n)
	}

	// Upstream mode: the same pair creates (201), then finds (200).
	ritualsCurrent.Store(nil)
	if w := post(s.alice, s.bob); w.Code != http.StatusCreated {
		t.Fatalf("upstream create: %d %s", w.Code, w.Body.String())
	}
	if w := post(s.bob, s.alice); w.Code != http.StatusOK {
		t.Fatalf("upstream find: %d %s", w.Code, w.Body.String())
	}

	// Rituals mode again: the existing DM is not opened either.
	ritualsCurrent.Store(s.rt)
	defer ritualsCurrent.Store(nil)
	ritualsExpectUserNotFound(t, post(s.alice, s.bob), "existing DM")
	ritualsExpectUserNotFound(t, post(s.bob, s.alice), "existing DM, reversed")
}

// The startup count: DM guilds whose two members both hold a Rituals seat
// count; a DM with an unseated person does not. The statement runs in a READ
// ONLY transaction, which Postgres refuses to write in (25006), and leaves
// every table as it was.
func TestRitualsDMGuildCountDB(t *testing.T) {
	pool, cleanup := db.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()
	s := newRitualsTestSpace(t, pool)
	other := newRitualsTestSpace(t, pool) // seated in a different space
	loner := s.user(t)                    // no seat anywhere

	before, err := ritualsCountDMGuilds(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pool.CreateDMGuild(ctx, s.alice, s.bob); err != nil { // same space: counts
		t.Fatal(err)
	}
	if _, _, err := pool.CreateDMGuild(ctx, s.alice, other.bob); err != nil { // seats in two spaces: counts
		t.Fatal(err)
	}
	if _, _, err := pool.CreateDMGuild(ctx, s.bob, loner); err != nil { // one unseated member: no
		t.Fatal(err)
	}
	snapshot := func() [3]int64 {
		t.Helper()
		var c [3]int64
		if err := pool.QueryRow(ctx, `SELECT (SELECT COUNT(*) FROM servers), (SELECT COUNT(*) FROM server_members),
			(SELECT COUNT(*) FROM rituals.seats)`).Scan(&c[0], &c[1], &c[2]); err != nil {
			t.Fatal(err)
		}
		return c
	}
	was := snapshot()
	after, err := ritualsCountDMGuilds(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if after-before != 2 {
		t.Fatalf("count went %d -> %d, want +2", before, after)
	}
	if now := snapshot(); now != was {
		t.Fatalf("the count changed tables: %v -> %v", was, now)
	}

	// The transaction is read only: a write in the same helper is refused.
	_, err = ritualsReadOnlyCount(ctx, pool, `WITH d AS (DELETE FROM dm_pairs RETURNING 1) SELECT COUNT(*) FROM d`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25006" {
		t.Fatalf("write in read-only count: %v", err)
	}
	if ritualsErrCode(err) != "25006" || ritualsErrCode(context.DeadlineExceeded) != "timeout" || ritualsErrCode(errors.New("x")) != "error" {
		t.Fatal("error codes")
	}
	if now := snapshot(); now != was {
		t.Fatalf("the refused write changed tables: %v -> %v", was, now)
	}

	// The startup report never fails the caller.
	RitualsReportDMGuilds(ctx, pool)
}
