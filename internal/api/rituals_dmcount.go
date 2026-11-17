package api

// Rituals fork: the startup count of native DM guilds between Rituals seats
// (wave 2 sensitive-review check 7). ritualsAllowDM now refuses every native
// DM, but DM guilds made before that change still exist; this counts them so
// the number reaches the host log after a release, with no manual production
// query and no data change. Deciding what happens to them is the owner's.

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/hushhq/hush-server/internal/db"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const ritualsDMCountTimeout = 10 * time.Second

// ritualsDMGuildCountSQL counts is_dm guilds with at least two distinct
// members who each hold a seat in some Rituals space. It reads servers,
// server_members and rituals.seats only and returns one number.
const ritualsDMGuildCountSQL = `
SELECT count(*)
FROM servers s
WHERE s.is_dm = true
  AND (SELECT count(DISTINCT sm.user_id)
       FROM server_members sm
       WHERE sm.server_id = s.id
         AND EXISTS (SELECT 1 FROM rituals.seats se WHERE se.user_id = sm.user_id)) >= 2`

// ritualsReadOnlyCount runs one single-number statement inside a READ ONLY
// transaction, so Postgres itself refuses any write (SQLSTATE 25006).
func ritualsReadOnlyCount(ctx context.Context, pool *db.Pool, query string) (int64, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // read only: nothing to keep
	var n int64
	if err := tx.QueryRow(ctx, query).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// ritualsCountDMGuilds returns the number of native DM guilds between
// Rituals seats, bounded by ritualsDMCountTimeout.
func ritualsCountDMGuilds(ctx context.Context, pool *db.Pool) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, ritualsDMCountTimeout)
	defer cancel()
	return ritualsReadOnlyCount(ctx, pool, ritualsDMGuildCountSQL)
}

// ritualsErrCode is a row-free label for a failed count: the SQLSTATE of a
// Postgres error, "timeout", or "error".
func ritualsErrCode(err error) string {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr):
		return pgErr.Code
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "error"
	}
}

// RitualsReportDMGuilds logs the count once (main calls it at startup in
// RITUALS_MODE, after migrations and RitualsBootstrap). The line carries the
// number only; a failure logs an error code and is never fatal.
func RitualsReportDMGuilds(ctx context.Context, pool *db.Pool) {
	n, err := ritualsCountDMGuilds(ctx, pool)
	if err != nil {
		slog.Error("rituals: native dm guild count failed", "code", ritualsErrCode(err))
		return
	}
	slog.Info("rituals: native dm guilds between seats", "count", n)
}
