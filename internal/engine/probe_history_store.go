package engine

import (
	"context"
	"fmt"
	"maps"
	"slices"
)

// FileStore: probeHistory is account -> day -> rank, saved with the rest of
// the store file. At most probeHistoryDays days per account survive a prune.

func (s *FileStore) RecordProbeDay(_ context.Context, account, day string, rank int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.probeHistory[account][day] >= rank {
		return nil
	}
	if s.probeHistory == nil {
		s.probeHistory = map[string]map[string]int{}
	}
	if s.probeHistory[account] == nil {
		s.probeHistory[account] = map[string]int{}
	}
	s.probeHistory[account][day] = rank
	// ponytail: no rollback on a failed save, as SetHealthAlert; the next
	// successful save persists it.
	return s.saveLocked()
}

func (s *FileStore) ProbeHistory(_ context.Context, since string) (map[string]map[string]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]map[string]int, len(s.probeHistory))
	for account, days := range s.probeHistory {
		for day, rank := range days {
			if day < since {
				continue
			}
			if out[account] == nil {
				out[account] = map[string]int{}
			}
			out[account][day] = rank
		}
	}
	return out, nil
}

func (s *FileStore) PruneProbeHistory(_ context.Context, before string, keep []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for account, days := range s.probeHistory {
		if !slices.Contains(keep, account) {
			delete(s.probeHistory, account)
			changed = true
			continue
		}
		n := len(days)
		maps.DeleteFunc(days, func(day string, _ int) bool { return day < before })
		if len(days) == 0 {
			delete(s.probeHistory, account)
		}
		changed = changed || len(days) != n
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

// PgStore: one row per (account, day). rank is 1 up, 2 degraded, 3 down; the
// upsert only ever raises it.
const probeHistorySchema = `
CREATE TABLE IF NOT EXISTS narthex_probe_history (
    account TEXT NOT NULL,
    day     DATE NOT NULL,
    rank    SMALLINT NOT NULL,
    PRIMARY KEY (account, day)
);
CREATE INDEX IF NOT EXISTS narthex_probe_history_day_idx ON narthex_probe_history (day);`

func (s *PgStore) RecordProbeDay(ctx context.Context, account, day string, rank int) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO narthex_probe_history (account, day, rank) VALUES ($1, $2::date, $3)
ON CONFLICT (account, day) DO UPDATE SET rank = EXCLUDED.rank
WHERE narthex_probe_history.rank < EXCLUDED.rank`, account, day, rank)
	if err != nil {
		return fmt.Errorf("record probe history: %w", err)
	}
	return nil
}

func (s *PgStore) ProbeHistory(ctx context.Context, since string) (map[string]map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT account, to_char(day, 'YYYY-MM-DD'), rank FROM narthex_probe_history WHERE day >= $1::date`, since)
	if err != nil {
		return nil, fmt.Errorf("load probe history: %w", err)
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var account, day string
		var rank int
		if err := rows.Scan(&account, &day, &rank); err != nil {
			return nil, fmt.Errorf("load probe history: %w", err)
		}
		if out[account] == nil {
			out[account] = map[string]int{}
		}
		out[account][day] = rank
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load probe history: %w", err)
	}
	return out, nil
}

func (s *PgStore) PruneProbeHistory(ctx context.Context, before string, keep []string) error {
	if keep == nil {
		keep = []string{}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM narthex_probe_history WHERE day < $1::date OR NOT (account = ANY($2))`, before, keep); err != nil {
		return fmt.Errorf("prune probe history: %w", err)
	}
	return nil
}
