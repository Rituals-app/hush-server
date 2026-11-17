package api

// Rituals fork: verifyFresh unit tests (no database) and the at/call reply
// (TEST_DATABASE_URL, skipped when unset, synthetic users only). Keys are
// generated per run; nothing here is a real Rituals key.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hushhq/hush-server/internal/db"
)

func ritualsTestSign(t *testing.T, priv ed25519.PrivateKey, prefix, domain string, payload interface{}) string {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, append([]byte(domain), b...))
	enc := base64.RawURLEncoding
	return prefix + enc.EncodeToString(b) + "." + enc.EncodeToString(sig)
}

func TestRitualsVerifyFresh(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	rt := &ritualsRuntime{origin: "https://space.rit.al", pubKey: pub, now: func() time.Time { return now }}
	hex := strings.Repeat("ab", 32)
	pair := map[string]string{"sp": hex, "sub": hex}
	base := func() map[string]interface{} {
		return map[string]interface{}{
			"v": 1, "aud": "https://space.rit.al",
			"pairs": []interface{}{pair, pair},
			"iat":   now.Unix(), "exp": now.Unix() + 60,
		}
	}

	good := ritualsTestSign(t, priv, ritualsFreshPrefix, ritualsFreshDomain, base())
	p, verr := rt.verifyFresh(good)
	if verr != nil || len(p.Pairs) != 2 || p.Pairs[0].Sp != hex {
		t.Fatalf("good token: %v %+v", verr, p)
	}

	cases := map[string]struct {
		token string
		want  *ritualsError
	}{}
	add := func(name string, mut func(m map[string]interface{}), prefix, domain string, want *ritualsError) {
		m := base()
		if mut != nil {
			mut(m)
		}
		cases[name] = struct {
			token string
			want  *ritualsError
		}{ritualsTestSign(t, priv, prefix, domain, m), want}
	}
	add("sync domain", nil, ritualsFreshPrefix, ritualsSyncDomain, errRitualsBadFresh)
	add("ticket prefix", nil, ritualsTicketPrefix, ritualsFreshDomain, errRitualsBadFresh)
	add("lifetime over 60s", func(m map[string]interface{}) { m["exp"] = now.Unix() + 61 }, ritualsFreshPrefix, ritualsFreshDomain, errRitualsBadFresh)
	add("wrong aud", func(m map[string]interface{}) { m["aud"] = "https://space.rituals.app" }, ritualsFreshPrefix, ritualsFreshDomain, errRitualsBadFresh)
	add("missing pairs", func(m map[string]interface{}) { delete(m, "pairs") }, ritualsFreshPrefix, ritualsFreshDomain, errRitualsBadFresh)
	add("bad hex", func(m map[string]interface{}) {
		m["pairs"] = []interface{}{map[string]string{"sp": strings.ToUpper(hex), "sub": hex}}
	}, ritualsFreshPrefix, ritualsFreshDomain, errRitualsBadFresh)
	add("too many pairs", func(m map[string]interface{}) {
		many := make([]interface{}, ritualsMaxFreshPair+1)
		for i := range many {
			many[i] = pair
		}
		m["pairs"] = many
	}, ritualsFreshPrefix, ritualsFreshDomain, errRitualsBadFresh)
	add("expired", func(m map[string]interface{}) {
		m["iat"] = now.Unix() - 200
		m["exp"] = now.Unix() - 150
	}, ritualsFreshPrefix, ritualsFreshDomain, errRitualsFreshExpired)

	for name, c := range cases {
		if _, verr := rt.verifyFresh(c.token); verr != c.want {
			t.Errorf("%s: got %v, want %v", name, verr, c.want)
		}
	}

	// 64 pairs must fit under the token and body limits.
	m := base()
	full := make([]interface{}, ritualsMaxFreshPair)
	for i := range full {
		full[i] = pair
	}
	m["pairs"] = full
	tok := ritualsTestSign(t, priv, ritualsFreshPrefix, ritualsFreshDomain, m)
	if len(tok)+len(`{"token":""}`) > ritualsFreshBodyLimit {
		t.Fatalf("64-pair token is %d bytes, over the body limit", len(tok))
	}
	if _, verr := rt.verifyFresh(tok); verr != nil {
		t.Fatalf("64 pairs: %v", verr)
	}
}

// The worked example of LANE-EF-WIRE Item 5 (computed independently with
// printf | shasum -a 256): tag, NUL, the uuid::text of the message id.
func TestRitualsMarkVector(t *testing.T) {
	if got := ritualsMark("3f2b8c1e-9d4a-4c6b-8e21-7a5d0f9b1c34"); got != "7d9c5df6d051f79aa0d12f8fc2f5b1cb" {
		t.Fatalf("mark = %s", got)
	}
	if got := ritualsMark("3f2b8c1e-9d4a-4c6b-8e21-7a5d0f9b1c35"); len(got) != 32 || got == "7d9c5df6d051f79aa0d12f8fc2f5b1cb" {
		t.Fatalf("neighbour mark = %s", got)
	}
}

func TestRitualsFreshAtFloor(t *testing.T) {
	cases := map[int64]int64{0: 0, -5: 0, 1: 0, 299: 0, 300: 300, 301: 300, 1_800_000_437: 1_800_000_300, 1_800_000_600: 1_800_000_600}
	for in, want := range cases {
		if got := ritualsFreshAt(in); got != want {
			t.Errorf("ritualsFreshAt(%d) = %d, want %d", in, got, want)
		}
	}
	var nilState *VoiceState
	if nilState.anyCall() {
		t.Fatal("a nil tracker reported a call")
	}
}

// TestRitualsFreshAtCallDB: at follows the mark (others' messages only,
// floored to 300 s, 0 when none) and call counts seated people (not devices,
// viewer included, capped at 9, 0 when unclaimed), all parallel to marks in
// input order; the HTTP reply carries the three arrays.
func TestRitualsFreshAtCallDB(t *testing.T) {
	pool, cleanup := db.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()
	s := newRitualsTestSpace(t, pool)
	voice := NewVoiceState()
	s.rt.voice = voice
	aliceTwo := s.user(t) // Alice's second device: a second seat under subA
	s.claim(t, aliceTwo, s.subA, "member")
	subC := ritualsTestHex(t, 32) // never claimed
	unknown := ritualsTestHex(t, 32)
	if s.voiceCh == "" {
		t.Fatal("the space has no voice channel")
	}
	room := "channel-" + s.voiceCh

	// The unknown pair first and the unclaimed pair inside, to prove input order.
	pairs := []ritualsFreshPair{{Sp: unknown, Sub: s.subA}, {Sp: s.sp, Sub: s.subA}, {Sp: s.sp, Sub: subC}, {Sp: s.sp, Sub: s.subB}}
	fresh := func() *ritualsFreshReply {
		t.Helper()
		got, err := s.rt.queryFresh(ctx, pairs)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Marks) != len(pairs) || len(got.At) != len(pairs) || len(got.Call) != len(pairs) {
			t.Fatalf("lengths %d/%d/%d, want %d", len(got.Marks), len(got.At), len(got.Call), len(pairs))
		}
		return got
	}
	expectAt := func(got *ritualsFreshReply, want ...int64) {
		t.Helper()
		for i := range want {
			if got.At[i] != want[i] {
				t.Fatalf("at = %v, want %v", got.At, want)
			}
		}
	}
	expectCall := func(want ...int) {
		t.Helper()
		got := fresh()
		for i := range want {
			if got.Call[i] != want[i] {
				t.Fatalf("call = %v, want %v", got.Call, want)
			}
		}
	}
	send := func(from string, at time.Time) string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO messages (channel_id, sender_id, recipient_id, ciphertext, "timestamp")
			VALUES ($1, $2, NULL, '\x00', $3) RETURNING id::text`, s.textCh, from, at).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	// No messages, no calls: zeros everywhere, the right lengths.
	got := fresh()
	expectAt(got, 0, 0, 0, 0)
	expectCall(0, 0, 0, 0)
	if got.Marks[0] != "" || got.Marks[1] != "" || got.Marks[2] != "" || got.Marks[3] != "" {
		t.Fatalf("marks = %v", got.Marks)
	}

	// base is a multiple of 300. Bob writes at base+437.25 s: Alice's at is
	// floored to base+300 and names the same message as her mark.
	base := time.Unix(1_800_000_000, 0).UTC()
	fromBob := send(s.bob, base.Add(437*time.Second+250*time.Millisecond))
	got = fresh()
	expectAt(got, 0, base.Unix()+300, 0, 0)
	if got.Marks[1] != ritualsMark(fromBob) || got.Marks[3] != "" {
		t.Fatalf("marks = %v", got.Marks)
	}
	// Alice's own newer message (second device) never moves her at; Bob's
	// pair now has Alice's message, floored (base+1000 -> base+900).
	fromAlice := send(aliceTwo, base.Add(1000*time.Second))
	got = fresh()
	expectAt(got, 0, base.Unix()+300, 0, base.Unix()+900)
	if got.Marks[1] != ritualsMark(fromBob) || got.Marks[3] != ritualsMark(fromAlice) {
		t.Fatalf("marks = %v", got.Marks)
	}
	// A message exactly on a bucket edge keeps its value.
	edge := send(s.bob, base.Add(1200*time.Second))
	expectAt(fresh(), 0, base.Unix()+1200, 0, base.Unix()+900)

	// Calls. Alice on two devices is one person, and the viewer counts.
	voice.join(room, s.alice, "Synthetic")
	voice.join(room, aliceTwo, "Synthetic")
	expectCall(0, 1, 0, 1)
	voice.join(room, s.bob, "Synthetic")
	expectCall(0, 2, 0, 2)
	// Someone with no seat in this space and a non-UUID identity are no one.
	voice.join(room, s.user(t), "Synthetic")
	voice.join(room, "not-a-uuid", "Synthetic")
	expectCall(0, 2, 0, 2)
	// A call in another space's voice channel never counts here.
	other := newRitualsTestSpace(t, pool)
	voice.join("channel-"+other.voiceCh, other.alice, "Synthetic")
	expectCall(0, 2, 0, 2)
	// Ten or more people: capped at 9.
	for i := 0; i < 9; i++ {
		u := s.user(t)
		s.claim(t, u, ritualsTestHex(t, 32), "member")
		voice.join(room, u, "Synthetic")
	}
	expectCall(0, 9, 0, 9) // 11 seated people in the call
	// Everyone leaves: back to 0.
	voice.rooms = map[string]map[string]voiceParticipant{}
	expectCall(0, 0, 0, 0)
	voice.join(room, s.bob, "Synthetic")

	// The HTTP reply: three parallel arrays.
	tok := ritualsTestSign(t, s.priv, ritualsFreshPrefix, ritualsFreshDomain, map[string]interface{}{
		"v": 1, "aud": "https://space.rit.al",
		"pairs": []map[string]string{{"sp": s.sp, "sub": s.subA}, {"sp": s.sp, "sub": subC}},
		"iat":   s.now.Unix(), "exp": s.now.Unix() + 60,
	})
	body, _ := json.Marshal(map[string]string{"token": tok})
	w := httptest.NewRecorder()
	s.rt.handleFresh(w, httptest.NewRequest(http.MethodPost, "/spaces/fresh", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("fresh: %d %s", w.Code, w.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil || len(raw) != 3 {
		t.Fatalf("reply %s: %v", w.Body.String(), err)
	}
	var reply struct {
		Marks []string `json:"marks"`
		At    []int64  `json:"at"`
		Call  []int    `json:"call"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if len(reply.Marks) != 2 || reply.Marks[0] != ritualsMark(edge) || reply.Marks[1] != "" ||
		len(reply.At) != 2 || reply.At[0] != base.Unix()+1200 || reply.At[1] != 0 ||
		len(reply.Call) != 2 || reply.Call[0] != 1 || reply.Call[1] != 0 {
		t.Fatalf("reply = %s", w.Body.String())
	}
}
