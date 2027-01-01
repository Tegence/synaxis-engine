package engine

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

func (s *FileStore) PutKnowledge(ctx context.Context, d KnowledgeDocument) error {
	if !d.valid() {
		return ErrKnowledgeConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := d.Source + "\x00" + d.ID
	old, exists := s.knowledgeDocuments[key]
	if exists && d.Version < old.Version {
		return nil
	}
	if exists && d.Version == old.Version {
		if knowledgeDigest(d) != knowledgeDigest(old) {
			return ErrKnowledgeConflict
		}
		return nil
	}
	// Per-source capacity: live documents are capped at knowledgeMaxDocuments.
	// Tombstones never refuse a document: at knowledgeMaxTotalEntries they go.
	live, total := 0, 0
	for _, doc := range s.knowledgeDocuments {
		if doc.Source != d.Source {
			continue
		}
		total++
		if !doc.Deleted {
			live++
		}
	}
	if !d.Deleted && (!exists || old.Deleted) && live >= knowledgeMaxDocuments {
		return ErrKnowledgeCapacity
	}
	cleared := map[string]KnowledgeDocument{}
	if !exists && total >= knowledgeMaxTotalEntries {
		for k, doc := range s.knowledgeDocuments {
			if doc.Source == d.Source && doc.Deleted {
				cleared[k] = doc
				delete(s.knowledgeDocuments, k)
			}
		}
	}
	if s.knowledgeDocuments == nil {
		s.knowledgeDocuments = map[string]KnowledgeDocument{}
	}
	s.knowledgeDocuments[key] = d
	if err := s.saveLocked(); err != nil {
		for k, doc := range cleared {
			s.knowledgeDocuments[k] = doc
		}
		if exists {
			s.knowledgeDocuments[key] = old
		} else {
			delete(s.knowledgeDocuments, key)
		}
		return err
	}
	return nil
}
func (s *FileStore) VisitKnowledge(ctx context.Context, source string, visit func(KnowledgeDocument) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.knowledgeDocuments {
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.Source == source {
			if err := visit(d); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *FileStore) KnowledgeStats(ctx context.Context, source string) (KnowledgeStats, error) {
	if err := ctx.Err(); err != nil {
		return KnowledgeStats{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := KnowledgeStats{Source: source, MaxDocuments: knowledgeMaxDocuments}
	for _, d := range s.knowledgeDocuments {
		if d.Source != source {
			continue
		}
		stats.TotalEntries++
		if d.Deleted {
			stats.Tombstones++
		} else {
			stats.LiveDocuments++
		}
	}
	return stats, nil
}
func (s *FileStore) CompactKnowledge(ctx context.Context, source string, beforeVersion int64) (KnowledgeCompactResult, error) {
	if err := ctx.Err(); err != nil {
		return KnowledgeCompactResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := map[string]KnowledgeDocument{}
	res := KnowledgeCompactResult{Source: source}
	for k, d := range s.knowledgeDocuments {
		if d.Source != source {
			continue
		}
		if d.Deleted && (beforeVersion == 0 || d.Version <= beforeVersion) {
			removed[k] = d
			delete(s.knowledgeDocuments, k)
			res.RemovedTombstones++
		} else if d.Deleted {
			res.Tombstones++
		} else {
			res.LiveDocuments++
		}
	}
	if len(removed) > 0 {
		if err := s.saveLocked(); err != nil {
			for k, d := range removed {
				s.knowledgeDocuments[k] = d
			}
			return KnowledgeCompactResult{}, err
		}
	}
	return res, nil
}
func (s *FileStore) PurgeKnowledge(ctx context.Context, source string) (KnowledgePurgeResult, error) {
	if err := ctx.Err(); err != nil {
		return KnowledgePurgeResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := map[string]KnowledgeDocument{}
	for k, d := range s.knowledgeDocuments {
		if d.Source == source {
			removed[k] = d
			delete(s.knowledgeDocuments, k)
		}
	}
	if len(removed) > 0 {
		if err := s.saveLocked(); err != nil {
			for k, d := range removed {
				s.knowledgeDocuments[k] = d
			}
			return KnowledgePurgeResult{}, err
		}
	}
	return KnowledgePurgeResult{Source: source, Removed: len(removed)}, nil
}
func (s *PgStore) PutKnowledge(ctx context.Context, d KnowledgeDocument) error {
	if !d.valid() {
		return ErrKnowledgeConflict
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize admission and version changes, including concurrent first inserts.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(738451922)`); err != nil {
		return err
	}
	var version int64
	var digest string
	var wasDeleted bool
	err = tx.QueryRow(ctx, `SELECT version,digest,deleted FROM synaxis_knowledge_documents WHERE source=$1 AND id=$2`, d.Source, d.ID).Scan(&version, &digest, &wasDeleted)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	hash := knowledgeDigest(d)
	if exists && d.Version < version {
		return nil
	}
	if exists && d.Version == version {
		if hash != digest {
			return ErrKnowledgeConflict
		}
		return nil
	}
	if !exists || (!d.Deleted && wasDeleted) {
		var total, live int
		if err = tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE NOT deleted) FROM synaxis_knowledge_documents WHERE source=$1`, d.Source).Scan(&total, &live); err != nil {
			return err
		}
		if !d.Deleted && live >= knowledgeMaxDocuments {
			return ErrKnowledgeCapacity
		}
		// Tombstones never refuse a document: at the total limit they go.
		if !exists && total >= knowledgeMaxTotalEntries {
			if _, err = tx.Exec(ctx, `DELETE FROM synaxis_knowledge_documents WHERE source=$1 AND deleted`, d.Source); err != nil {
				return err
			}
		}
	}
	raw, _ := json.Marshal(d)
	encrypted, err := s.enc(string(raw))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO synaxis_knowledge_documents(source,id,version,digest,deleted,payload) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(source,id) DO UPDATE SET version=EXCLUDED.version,digest=EXCLUDED.digest,deleted=EXCLUDED.deleted,payload=EXCLUDED.payload`, d.Source, d.ID, d.Version, hash, d.Deleted, encrypted)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *PgStore) KnowledgeStats(ctx context.Context, source string) (KnowledgeStats, error) {
	stats := KnowledgeStats{Source: source, MaxDocuments: knowledgeMaxDocuments}
	err := s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE NOT deleted), count(*) FILTER (WHERE deleted) FROM synaxis_knowledge_documents WHERE source=$1`, source).Scan(&stats.TotalEntries, &stats.LiveDocuments, &stats.Tombstones)
	return stats, err
}
func (s *PgStore) CompactKnowledge(ctx context.Context, source string, beforeVersion int64) (KnowledgeCompactResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return KnowledgeCompactResult{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(738451922)`); err != nil {
		return KnowledgeCompactResult{}, err
	}
	var removed int64
	if beforeVersion == 0 {
		tag, err := tx.Exec(ctx, `DELETE FROM synaxis_knowledge_documents WHERE source=$1 AND deleted=true`, source)
		if err != nil {
			return KnowledgeCompactResult{}, err
		}
		removed = tag.RowsAffected()
	} else {
		tag, err := tx.Exec(ctx, `DELETE FROM synaxis_knowledge_documents WHERE source=$1 AND deleted=true AND version<=$2`, source, beforeVersion)
		if err != nil {
			return KnowledgeCompactResult{}, err
		}
		removed = tag.RowsAffected()
	}
	res := KnowledgeCompactResult{Source: source, RemovedTombstones: int(removed)}
	if err = tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT deleted), count(*) FILTER (WHERE deleted) FROM synaxis_knowledge_documents WHERE source=$1`, source).Scan(&res.LiveDocuments, &res.Tombstones); err != nil {
		return KnowledgeCompactResult{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return KnowledgeCompactResult{}, err
	}
	return res, nil
}
func (s *PgStore) PurgeKnowledge(ctx context.Context, source string) (KnowledgePurgeResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return KnowledgePurgeResult{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(738451922)`); err != nil {
		return KnowledgePurgeResult{}, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM synaxis_knowledge_documents WHERE source=$1`, source)
	if err != nil {
		return KnowledgePurgeResult{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return KnowledgePurgeResult{}, err
	}
	return KnowledgePurgeResult{Source: source, Removed: int(tag.RowsAffected())}, nil
}
func (s *PgStore) VisitKnowledge(ctx context.Context, source string, visit func(KnowledgeDocument) error) error {
	rows, err := s.pool.Query(ctx, `SELECT payload FROM synaxis_knowledge_documents WHERE source=$1 ORDER BY id`, source)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err = rows.Scan(&raw); err != nil {
			return err
		}
		raw, err = s.dec(raw)
		if err != nil {
			return err
		}
		var d KnowledgeDocument
		if err = json.Unmarshal([]byte(raw), &d); err != nil {
			return err
		}
		if err = visit(d); err != nil {
			return err
		}
	}
	return rows.Err()
}
