package api

// Rituals fork, train 29: the text group-info guard keeps the FIRST epoch-0
// row. Two devices that reach a new text channel at once each create an
// epoch-0 group and PUT its info; a later epoch-0 PUT must not replace the
// first, or the first creator is left alone in a private group. The reply
// stays 204 in every case (wire contract D6). DB tests run against
// TEST_DATABASE_URL (skipped when unset) with synthetic users and bytes.

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/hushhq/hush-server/internal/db"
	"github.com/hushhq/hush-server/internal/version"
)

func TestRitualsTextGroupInfoEpochZeroFirstWinsDB(t *testing.T) {
	pool, cleanup := db.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()
	suite := version.CurrentMLSCiphersuite
	b64 := base64.StdEncoding.EncodeToString
	h := &mlsHandler{store: pool, hub: &ritualsFakeMLSHub{}}
	defer ritualsCurrent.Store(nil)

	type body = map[string]interface{}
	put := func(ch, user, query string, epoch int64, info []byte) int {
		t.Helper()
		w := httptest.NewRecorder()
		h.putGroupInfo(w, ritualsMLSRequest(http.MethodPut, ch, user, "synthetic-device-a", query,
			body{"groupInfo": b64(info), "epoch": epoch, "ciphersuite": suite}))
		return w.Code
	}
	stored := func(ch, groupType string) ([]byte, int64) {
		t.Helper()
		var b []byte
		var e int64
		if err := pool.QueryRow(ctx, `SELECT group_info_bytes, epoch FROM mls_group_info
			WHERE channel_id = $1 AND group_type = $2 AND ciphersuite = $3`, ch, groupType, suite).Scan(&b, &e); err != nil {
			t.Fatalf("read stored info: %v", err)
		}
		return b, e
	}
	want := func(step, ch, groupType string, info []byte, epoch int64) {
		t.Helper()
		b, e := stored(ch, groupType)
		if !bytes.Equal(b, info) || e != epoch {
			t.Fatalf("%s: stored %q at %d, want %q at %d", step, b, e, info, epoch)
		}
	}
	expect204 := func(step string, code int) {
		t.Helper()
		if code != http.StatusNoContent {
			t.Fatalf("%s: code %d, want 204", step, code)
		}
	}

	// The guard, step by step, on one fresh text channel.
	s := newRitualsTestSpace(t, pool)
	ritualsCurrent.Store(s.rt)
	first, second := []byte("synthetic-epoch0-alice"), []byte("synthetic-epoch0-bob")

	expect204("first epoch-0 PUT", put(s.textCh, s.alice, "", 0, first))
	want("first epoch-0 PUT", s.textCh, "text", first, 0)

	// A second creator's epoch-0 PUT with different bytes: 204, first bytes kept.
	expect204("second epoch-0 PUT", put(s.textCh, s.bob, "", 0, second))
	want("second epoch-0 PUT", s.textCh, "text", first, 0)

	// The same bytes again (a retry): 204, unchanged.
	expect204("same epoch-0 bytes again", put(s.textCh, s.alice, "", 0, first))
	want("same epoch-0 bytes again", s.textCh, "text", first, 0)

	// Epoch 1 after epoch 0 wins.
	at1a := []byte("synthetic-epoch1-premerge")
	expect204("epoch 1 after 0", put(s.textCh, s.bob, "", 1, at1a))
	want("epoch 1 after 0", s.textCh, "text", at1a, 1)

	// An equal epoch >= 1 still overwrites (the post-merge PUT).
	at1b := []byte("synthetic-epoch1-postmerge")
	expect204("equal epoch 1", put(s.textCh, s.bob, "", 1, at1b))
	want("equal epoch 1", s.textCh, "text", at1b, 1)

	// A lower epoch never overwrites, epoch 0 included.
	expect204("epoch 0 under 1", put(s.textCh, s.alice, "", 0, first))
	want("epoch 0 under 1", s.textCh, "text", at1b, 1)
	at3 := []byte("synthetic-epoch3")
	expect204("epoch 3", put(s.textCh, s.alice, "", 3, at3))
	expect204("epoch 2 under 3", put(s.textCh, s.alice, "", 2, []byte("synthetic-epoch2")))
	want("epoch 2 under 3", s.textCh, "text", at3, 3)

	// The commit path still moves a stored epoch-0 row forward: a join
	// built on epoch 0 is stored at label 1 and its group info replaces
	// the epoch-0 row through the same statement.
	s2 := newRitualsTestSpace(t, pool)
	ritualsCurrent.Store(s2.rt)
	expect204("fresh epoch-0 PUT", put(s2.textCh, s2.alice, "", 0, first))
	joined := []byte("synthetic-join-info-epoch1")
	w := httptest.NewRecorder()
	h.postCommit(w, ritualsMLSRequest(http.MethodPost, s2.textCh, s2.bob, "synthetic-device-b", "",
		body{"commitBytes": b64(ritualsTestCommit(1, 16, 1, 0)), "groupInfo": b64(joined), "epoch": 1, "parentEpoch": 0, "ciphersuite": suite}))
	expect204("join commit on epoch 0", w.Code)
	want("join commit on epoch 0", s2.textCh, "text", joined, 1)

	// Concurrent epoch-0 PUTs on a fresh channel: every one answers 204,
	// one row is stored, it is one of the senders' bytes, and it stays.
	s3 := newRitualsTestSpace(t, pool)
	ritualsCurrent.Store(s3.rt)
	const racers = 8
	codes := make([]int, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			user := s3.alice
			if i%2 == 1 {
				user = s3.bob
			}
			codes[i] = put(s3.textCh, user, "", 0, []byte(fmt.Sprintf("synthetic-racer-%d", i)))
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		expect204(fmt.Sprintf("racer %d", i), c)
	}
	kept, e := stored(s3.textCh, "text")
	var n int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM mls_group_info WHERE channel_id = $1 AND group_type = 'text'`, s3.textCh).Scan(&n); err != nil || n != 1 || e != 0 ||
		!bytes.HasPrefix(kept, []byte("synthetic-racer-")) {
		t.Fatalf("racers: %d rows, kept %q at %d, %v", n, kept, e, err)
	}
	expect204("late epoch-0 PUT", put(s3.textCh, s3.alice, "", 0, []byte("synthetic-late")))
	want("late epoch-0 PUT", s3.textCh, "text", kept, 0)

	// Voice keeps the upstream blind upsert: a second epoch-0 PUT overwrites.
	if s3.voiceCh != "" {
		expect204("voice epoch 0", put(s3.voiceCh, s3.alice, "?type=voice", 0, first))
		expect204("voice epoch 0 again", put(s3.voiceCh, s3.bob, "?type=voice", 0, second))
		want("voice epoch 0 again", s3.voiceCh, "voice", second, 0)
	} else {
		t.Log("no voice channel in the synthetic space; voice case not run")
	}

	// Outside Rituals mode the upstream path runs unchanged: last write wins.
	ritualsCurrent.Store(nil)
	s4 := newRitualsTestSpace(t, pool)
	ritualsCurrent.Store(nil)
	expect204("upstream epoch 0", put(s4.textCh, s4.alice, "", 0, first))
	expect204("upstream epoch 0 again", put(s4.textCh, s4.bob, "", 0, second))
	want("upstream epoch 0 again", s4.textCh, "text", second, 0)
}
