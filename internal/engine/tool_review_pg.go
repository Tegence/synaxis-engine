package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// accepted and seen are JSON objects of ToolDefinition by tool name. They come
// from a tool listing, so like tool hints they are not encrypted. They are
// TEXT because a provider's text may hold \u0000, which JSONB refuses.
const toolReviewsSchema = `
CREATE TABLE IF NOT EXISTS narthex_account_tool_reviews (
    account_name   TEXT PRIMARY KEY REFERENCES narthex_accounts(name) ON DELETE CASCADE,
    incarnation_id TEXT NOT NULL,
    hold           BOOLEAN NOT NULL DEFAULT false,
    accepted       TEXT NOT NULL,
    seen           TEXT NOT NULL,
    seen_at        TIMESTAMPTZ NOT NULL,
    reviewed_at    TIMESTAMPTZ NOT NULL
);`

const toolReviewCols = `account_name,incarnation_id,hold,accepted,seen,seen_at,reviewed_at`

var _ ToolReviewStore = (*PgStore)(nil)

func scanToolReview(row accountScanner) (ToolReview, error) {
	var r ToolReview
	var accepted, seen string
	if err := row.Scan(&r.Account, &r.IncarnationID, &r.Hold, &accepted, &seen, &r.SeenAt, &r.ReviewedAt); err != nil {
		return ToolReview{}, err
	}
	if err := json.Unmarshal([]byte(accepted), &r.Accepted); err != nil {
		return ToolReview{}, fmt.Errorf("decode accepted tools of %q: %w", r.Account, err)
	}
	if err := json.Unmarshal([]byte(seen), &r.Seen); err != nil {
		return ToolReview{}, fmt.Errorf("decode listed tools of %q: %w", r.Account, err)
	}
	r.SeenAt, r.ReviewedAt = r.SeenAt.UTC(), r.ReviewedAt.UTC()
	return r, nil
}

func (s *PgStore) ToolReview(ctx context.Context, account string) (ToolReview, bool, error) {
	review, err := scanToolReview(s.pool.QueryRow(ctx, `SELECT `+toolReviewCols+` FROM narthex_account_tool_reviews WHERE account_name=$1`, account))
	if errors.Is(err, pgx.ErrNoRows) {
		return ToolReview{}, false, nil
	}
	return review, err == nil, err
}

func (s *PgStore) ToolReviews(ctx context.Context) ([]ToolReview, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+toolReviewCols+` FROM narthex_account_tool_reviews ORDER BY account_name COLLATE "C"`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ToolReview, error) { return scanToolReview(row) })
}

func (s *PgStore) ObserveTools(ctx context.Context, account, incarnationID string, tools map[string]ToolDefinition, at time.Time) (ToolReview, error) {
	if incarnationID == "" {
		return ToolReview{}, ErrAccountIncarnation
	}
	encoded, err := json.Marshal(tools)
	if err != nil {
		return ToolReview{}, err
	}
	// Postgres keeps microseconds; compare what it will hold.
	at = at.UTC().Truncate(time.Microsecond)
	current, err := scanToolReview(s.pool.QueryRow(ctx, `
SELECT r.account_name,r.incarnation_id,r.hold,r.accepted,r.seen,r.seen_at,r.reviewed_at
FROM narthex_account_tool_reviews r
JOIN narthex_accounts a ON a.name = r.account_name
WHERE r.account_name=$1 AND a.incarnation_id=$2`, account, incarnationID))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ToolReview{}, err
	}
	if err == nil && current.IncarnationID == incarnationID && (at.Before(current.SeenAt) || sameToolDefinitions(current.Seen, tools)) {
		return current, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ToolReview{}, err
	}
	defer tx.Rollback(ctx)
	// The lock makes the first listing accepted once, whichever instance
	// records it, and never lets an older listing replace a newer one.
	current, found, err := lockToolReviewTx(ctx, tx, account, incarnationID)
	if err != nil {
		return ToolReview{}, err
	}
	if !found {
		review := ToolReview{Account: account, IncarnationID: incarnationID, Accepted: tools, Seen: tools, SeenAt: at, ReviewedAt: at}
		if _, err := tx.Exec(ctx, `
INSERT INTO narthex_account_tool_reviews (`+toolReviewCols+`) VALUES ($1,$2,false,$3,$3,$4,$4)
ON CONFLICT (account_name) DO UPDATE SET incarnation_id=EXCLUDED.incarnation_id, hold=false,
	accepted=EXCLUDED.accepted, seen=EXCLUDED.seen, seen_at=EXCLUDED.seen_at, reviewed_at=EXCLUDED.reviewed_at`,
			account, incarnationID, string(encoded), at); err != nil {
			return ToolReview{}, err
		}
		return review, tx.Commit(ctx)
	}
	if at.Before(current.SeenAt) || sameToolDefinitions(current.Seen, tools) {
		return current, nil
	}
	review, withheld := current.observe(tools, at)
	if _, err := tx.Exec(ctx, `UPDATE narthex_account_tool_reviews SET seen=$2, seen_at=$3 WHERE account_name=$1`, account, string(encoded), at); err != nil {
		return ToolReview{}, err
	}
	if withheld {
		if _, err := tx.Exec(ctx, `UPDATE narthex_accounts SET revision=revision+1 WHERE name=$1`, account); err != nil {
			return ToolReview{}, err
		}
	}
	return review, tx.Commit(ctx)
}

// lockToolReviewTx locks the account, first as every other account write does,
// then its review. found is false when this incarnation has none.
func lockToolReviewTx(ctx context.Context, tx pgx.Tx, account, incarnationID string) (review ToolReview, found bool, err error) {
	var stored string
	err = tx.QueryRow(ctx, `SELECT incarnation_id FROM narthex_accounts WHERE name=$1 FOR UPDATE`, account).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (incarnationID == "" || stored != incarnationID)) {
		return ToolReview{}, false, ErrAccountIncarnation
	}
	if err != nil {
		return ToolReview{}, false, err
	}
	review, err = scanToolReview(tx.QueryRow(ctx, `SELECT `+toolReviewCols+` FROM narthex_account_tool_reviews WHERE account_name=$1 FOR UPDATE`, account))
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && review.IncarnationID != incarnationID) {
		return ToolReview{}, false, nil
	}
	return review, err == nil, err
}

func (s *PgStore) DecideToolReview(ctx context.Context, account, incarnationID string, decision ToolReviewDecision) (ToolReview, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ToolReview{}, err
	}
	defer tx.Rollback(ctx)
	current, found, err := lockToolReviewTx(ctx, tx, account, incarnationID)
	if err != nil {
		return ToolReview{}, err
	}
	if !found {
		return ToolReview{}, ErrToolReviewMissing
	}
	next, reproject, err := current.decide(decision)
	if err != nil {
		return ToolReview{}, err
	}
	if !next.holdChanged && next.acceptedChanges == 0 {
		return next, tx.Commit(ctx)
	}
	accepted, err := json.Marshal(next.Accepted)
	if err != nil {
		return ToolReview{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE narthex_account_tool_reviews SET hold=$2, accepted=$3, reviewed_at=$4 WHERE account_name=$1`,
		account, next.Hold, string(accepted), next.ReviewedAt); err != nil {
		return ToolReview{}, err
	}
	if reproject {
		if _, err := tx.Exec(ctx, `UPDATE narthex_accounts SET revision=revision+1 WHERE name=$1`, account); err != nil {
			return ToolReview{}, err
		}
	}
	return next, tx.Commit(ctx)
}
