package engine

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// guardFlagged is hasGuardToken(guard, flaggedGuardToken) in SQL. The partial
// index is used only while its predicate and the queries spell this the same.
const guardFlagged = `(',' || guard || ',') LIKE '%,flagged:injection,%'`

const activityIndexes = `
CREATE INDEX IF NOT EXISTS tool_calls_open_flags_idx ON tool_calls (ts DESC, id DESC)
    WHERE triage = '' AND ` + guardFlagged + `;`

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// sqlArgs numbers the values of a statement built from optional conditions.
type sqlArgs struct{ values []any }

func (a *sqlArgs) add(value any) string {
	a.values = append(a.values, value)
	return fmt.Sprintf("$%d", len(a.values))
}

func scopeCondition(args *sqlArgs, scope CallScope) string {
	if scope.Everyone {
		return "true"
	}
	return "caller_subject <> '' AND caller_subject = ANY(" + args.add(append([]string{}, scope.Subjects...)) + "::text[])"
}

func (s *PgStore) SearchCalls(ctx context.Context, query CallQuery) ([]CallRecord, error) {
	if query.Limit <= 0 {
		return []CallRecord{}, nil
	}
	args := &sqlArgs{}
	where := []string{scopeCondition(args, query.Scope)}
	switch query.Status {
	case CallStatusErrors:
		where = append(where, "NOT ok")
	case CallStatusApproved, CallStatusDenied:
		where = append(where, "decision = "+args.add(string(query.Status)))
	case CallStatusOpenFlags:
		where = append(where, "triage = ''", guardFlagged)
	}
	if !query.Since.IsZero() {
		where = append(where, "ts >= "+args.add(query.Since))
	}
	if !query.Until.IsZero() {
		where = append(where, "ts < "+args.add(query.Until))
	}
	if !query.BeforeTS.IsZero() {
		where = append(where, "(ts, id) < ("+args.add(query.BeforeTS)+", "+args.add(query.BeforeID)+")")
	}
	if query.Text != "" {
		needle := args.add("%" + likeEscaper.Replace(query.Text) + "%")
		where = append(where, `((account || '__' || tool) ILIKE `+needle+` ESCAPE '\' OR connector ILIKE `+needle+
			` ESCAPE '\' OR decision ILIKE `+needle+` ESCAPE '\' OR guard ILIKE `+needle+` ESCAPE '\')`)
	}
	rows, err := s.pool.Query(ctx, `
SELECT id,ts,account,tool,ok,ms,error,connector,endpoint_kind,endpoint_generation,decision,guard,redacted_patterns,triage,caller_subject
FROM tool_calls WHERE `+strings.Join(where, " AND ")+`
ORDER BY ts DESC, id DESC LIMIT `+args.add(query.Limit), args.values...)
	if err != nil {
		return nil, fmt.Errorf("search tool calls: %w", err)
	}
	defer rows.Close()
	calls, err := s.scanSummaryCalls(rows)
	if err != nil {
		return nil, fmt.Errorf("search tool calls: %w", err)
	}
	if calls == nil {
		calls = []CallRecord{}
	}
	return calls, nil
}

func (s *PgStore) SummarizeCalls(ctx context.Context, scope CallScope, now time.Time) (CallSummary, error) {
	summary := emptyCallSummary(now)
	first := summary.Hours[0].Start
	args := &sqlArgs{}
	start := args.add(first)
	end := args.add(first.Add(activityHours * time.Hour))
	rows, err := s.pool.Query(ctx, `
SELECT floor(extract(epoch FROM ts - `+start+`::timestamptz) / 3600)::int,
       count(*), count(*) FILTER (WHERE NOT ok), count(*) FILTER (WHERE `+guardFlagged+`)
FROM tool_calls WHERE ts >= `+start+` AND ts < `+end+` AND `+scopeCondition(args, scope)+`
GROUP BY 1`, args.values...)
	if err != nil {
		return CallSummary{}, fmt.Errorf("total tool calls by hour: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var index int
		var hour CallHour
		if err := rows.Scan(&index, &hour.Calls, &hour.Errors, &hour.Flagged); err != nil {
			return CallSummary{}, fmt.Errorf("total tool calls by hour: %w", err)
		}
		if index < 0 || index >= activityHours {
			continue
		}
		hour.Start = summary.Hours[index].Start
		summary.Hours[index] = hour
	}
	if err := rows.Err(); err != nil {
		return CallSummary{}, fmt.Errorf("total tool calls by hour: %w", err)
	}
	args = &sqlArgs{}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM tool_calls WHERE triage = '' AND `+guardFlagged+` AND `+scopeCondition(args, scope), args.values...).
		Scan(&summary.OpenFlags); err != nil {
		return CallSummary{}, fmt.Errorf("count flagged tool calls: %w", err)
	}
	return summary, nil
}
