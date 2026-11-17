package api

// Rituals fork: POST /api/rituals/spaces/fresh {"token":"rtf1..."}.
//
// Server to server from the Rituals API: the signed token is the auth, as for
// /spaces/sync. Rituals learns one content-free mark per (sp, sub) pair: an
// opaque 32-hex digest of the newest text message in that space that someone
// other than that person sent, or "". Rituals compares it with the mark it
// stored when that person last opened the Space (its own "seen" record), so
// no read state, timestamp, sender or count ever leaves this server.
// 200 {"marks":[string, ...], "at":[int, ...], "call":[int, ...]}: three
// parallel arrays in input order, each as long as the token's pairs; 400
// bad_fresh, 403 fresh_expired, 500 fresh_failed.
//
// Per pair, U = every Hush user seated under (sp, sub) in rituals.seats (one
// per device identity). The newest qualifying message is the row with the
// largest ("timestamp", id) in a type='text' channel of the space whose
// recipient_id is NULL or in U and whose sender_id is NULL (a federated
// sender: someone else) or not in U. System messages live in system_messages
// and never count. mark = lowercase hex(SHA-256("rituals-space-mark-v1" ||
// 0x00 || m.id::text))[0:32]. An unknown space, an unclaimed (sp, sub) pair or
// no qualifying message gives "". Rate limiting: its own per-IP bucket (5/s,
// burst 60), outside the global limiter like /spaces/sync; the Rituals API
// caches, coalesces and caps its own calls.
//
// at (wave 2 §2.2-2.3) is the epoch seconds of the same message the mark
// names, floored to 300 s (five-minute buckets leak no cadence), or 0 when
// the mark is "". Like the mark it never moves for this sub's own messages,
// and it never comes from servers.last_active_at, which counts them.
//
// call (wave 2 §2.4) is the number of distinct people (seated subs, not
// devices) of the space in its voice channels right now, from the in-process
// VoiceState the LiveKit webhook keeps (the production tracker, passed in
// through RitualsOptions), capped at 9. It is 0 for an unclaimed pair or an
// unknown space, and the viewer counts. A participant identity that holds no
// seat of the space (an instance admin, say) is not a person of the space.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
)

const (
	ritualsFreshBodyLimit = 16 << 10
	ritualsMarkTag        = "rituals-space-mark-v1"
	ritualsMarkHexLen     = 32
	ritualsFreshAtBucket  = 300 // seconds
	ritualsFreshCallCap   = 9
)

// ritualsFreshSQL is one parameterised statement bounded by the 64-pair limit.
// For each text channel of the space the inner lateral takes the newest
// qualifying row with a backward scan of idx_messages_channel_timestamp
// (channel_id, "timestamp"), so the work per channel stops at the first row
// not sent by this sub's seats; the outer lateral picks the newest of those
// and also returns its whole epoch seconds (the "at" of the reply). The last
// lateral lists the space's voice channel ids for a claimed pair, only when
// $3 says some call is on anywhere in this process (else no lookup).
// Columns (migrations 000001, 000002, 000007, 000023): channels(id, server_id,
// type), messages(id, channel_id, sender_id NULLable, recipient_id NULLable,
// "timestamp" TIMESTAMPTZ); rituals.spaces(sp, server_id) and
// rituals.seats(sp, sub, user_id) from rituals.go.
const ritualsFreshSQL = `
SELECT p.ord, latest.id, latest.at, voice.ids
FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS p(sp, sub, ord)
CROSS JOIN LATERAL (
	SELECT array_agg(se.user_id) AS u
	FROM rituals.seats se
	WHERE se.sp = p.sp AND se.sub = p.sub
) seat
LEFT JOIN LATERAL (
	SELECT cm.id::text AS id, floor(extract(epoch FROM cm."timestamp"))::bigint AS at
	FROM rituals.spaces s
	JOIN channels c ON c.server_id = s.server_id AND c.type = 'text'
	CROSS JOIN LATERAL (
		SELECT m.id, m."timestamp"
		FROM messages m
		WHERE m.channel_id = c.id
		  AND (m.recipient_id IS NULL OR m.recipient_id = ANY(seat.u))
		  AND (m.sender_id IS NULL OR NOT (m.sender_id = ANY(seat.u)))
		ORDER BY m."timestamp" DESC, m.id DESC
		LIMIT 1
	) cm
	WHERE s.sp = p.sp AND seat.u IS NOT NULL
	ORDER BY cm."timestamp" DESC, cm.id DESC
	LIMIT 1
) latest ON true
LEFT JOIN LATERAL (
	SELECT array_agg(c.id::text) AS ids
	FROM rituals.spaces s
	JOIN channels c ON c.server_id = s.server_id AND c.type = 'voice'
	WHERE $3::boolean AND s.sp = p.sp AND seat.u IS NOT NULL
) voice ON true
ORDER BY p.ord`

// ritualsFreshSeatsSQL maps the Hush users now in a call to the subs they
// are seated under, for the spaces of the claimed pairs that have a call.
const ritualsFreshSeatsSQL = `
SELECT se.sp, se.user_id::text, se.sub
FROM rituals.seats se
WHERE se.sp = ANY($1::text[]) AND se.user_id = ANY($2::uuid[])`

// ritualsMark is the mark of one message id as Postgres prints uuid::text.
func ritualsMark(messageID string) string {
	h := sha256.New()
	h.Write([]byte(ritualsMarkTag))
	h.Write([]byte{0})
	h.Write([]byte(messageID))
	return hex.EncodeToString(h.Sum(nil))[:ritualsMarkHexLen]
}

// ritualsFreshReply is the /spaces/fresh body: three parallel arrays.
type ritualsFreshReply struct {
	Marks []string `json:"marks"`
	At    []int64  `json:"at"`
	Call  []int    `json:"call"`
}

func (rt *ritualsRuntime) handleFresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, ritualsFreshBodyLimit)).Decode(&req); err != nil {
		writeRitualsError(w, errRitualsBadFresh)
		return
	}
	p, verr := rt.verifyFresh(req.Token)
	if verr != nil {
		writeRitualsError(w, verr)
		return
	}
	reply, err := rt.queryFresh(r.Context(), p.Pairs)
	if err != nil {
		// The error never carries a row: no id, sender, space, sub or
		// timestamp is logged.
		slog.Error("rituals fresh", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "fresh_failed"})
		return
	}
	writeJSON(w, http.StatusOK, reply)
}

// ritualsFreshAt floors epoch seconds to the 300 s bucket; 0 stays 0.
func ritualsFreshAt(epoch int64) int64 {
	if epoch <= 0 {
		return 0
	}
	return epoch - epoch%ritualsFreshAtBucket
}

func (rt *ritualsRuntime) queryFresh(ctx context.Context, pairs []ritualsFreshPair) (*ritualsFreshReply, error) {
	out := &ritualsFreshReply{
		Marks: make([]string, len(pairs)),
		At:    make([]int64, len(pairs)),
		Call:  make([]int, len(pairs)),
	}
	if len(pairs) == 0 {
		return out, nil
	}
	sps := make([]string, len(pairs))
	subs := make([]string, len(pairs))
	for i, pair := range pairs {
		sps[i], subs[i] = pair.Sp, pair.Sub
	}
	rows, err := rt.pool.Query(ctx, ritualsFreshSQL, sps, subs, rt.voice.anyCall())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	voiceOf := make([][]string, len(pairs))
	for rows.Next() {
		var ord int64
		var id *string
		var at *int64
		var voice []string
		if err := rows.Scan(&ord, &id, &at, &voice); err != nil {
			return nil, err
		}
		if ord < 1 || ord > int64(len(pairs)) {
			continue
		}
		if id != nil {
			out.Marks[ord-1] = ritualsMark(*id)
			if at != nil {
				out.At[ord-1] = ritualsFreshAt(*at)
			}
		}
		voiceOf[ord-1] = voice
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := rt.countCalls(ctx, pairs, voiceOf, out.Call); err != nil {
		return nil, err
	}
	return out, nil
}

// countCalls fills call[i] with the distinct seated subs of pairs[i].Sp now
// in one of voiceOf[i] (that space's voice channels; nil for an unclaimed
// pair or unknown space), capped at ritualsFreshCallCap.
func (rt *ritualsRuntime) countCalls(ctx context.Context, pairs []ritualsFreshPair, voiceOf [][]string, call []int) error {
	if rt.voice == nil {
		return nil
	}
	channels := map[string]struct{}{}
	for _, ids := range voiceOf {
		for _, id := range ids {
			channels[id] = struct{}{}
		}
	}
	if len(channels) == 0 {
		return nil
	}
	inCall := rt.voice.snapshotByChannel(channels)
	if len(inCall) == 0 {
		return nil
	}
	// The users in a call per pair, and the spaces and users to look up.
	usersOf := make([]map[string]struct{}, len(pairs))
	spSet := map[string]struct{}{}
	userSet := map[string]struct{}{}
	for i, ids := range voiceOf {
		for _, ch := range ids {
			for _, p := range inCall[ch] {
				u, err := uuid.Parse(p.UserID)
				if err != nil {
					continue
				}
				if usersOf[i] == nil {
					usersOf[i] = map[string]struct{}{}
				}
				usersOf[i][u.String()] = struct{}{}
				spSet[pairs[i].Sp] = struct{}{}
				userSet[u.String()] = struct{}{}
			}
		}
	}
	if len(userSet) == 0 {
		return nil
	}
	spList := make([]string, 0, len(spSet))
	for sp := range spSet {
		spList = append(spList, sp)
	}
	userList := make([]string, 0, len(userSet))
	for u := range userSet {
		userList = append(userList, u)
	}
	rows, err := rt.pool.Query(ctx, ritualsFreshSeatsSQL, spList, userList)
	if err != nil {
		return err
	}
	defer rows.Close()
	subOf := map[[2]string]string{} // (sp, user) -> sub
	for rows.Next() {
		var sp, user, sub string
		if err := rows.Scan(&sp, &user, &sub); err != nil {
			return err
		}
		subOf[[2]string{sp, user}] = sub
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i, users := range usersOf {
		people := map[string]struct{}{}
		for u := range users {
			if sub, ok := subOf[[2]string{pairs[i].Sp, u}]; ok {
				people[sub] = struct{}{}
			}
		}
		call[i] = min(len(people), ritualsFreshCallCap)
	}
	return nil
}

// anyCall reports whether any voice room has a participant; a nil tracker
// (a runtime built without one) has none.
func (vs *VoiceState) anyCall() bool {
	if vs == nil {
		return false
	}
	vs.mu.RLock()
	defer vs.mu.RUnlock()
	return len(vs.rooms) > 0
}
