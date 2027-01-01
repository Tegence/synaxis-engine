package engine

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestPgStoreActivityHistory(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	ctx := context.Background()
	store, err := NewPgStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	remove := func() {
		if _, err := store.pool.Exec(ctx, `DELETE FROM tool_calls WHERE caller_subject LIKE 'usr\_pghistory%' OR tool = 'usr_pghistory_nobody'`); err != nil {
			t.Error(err)
		}
	}
	remove()
	defer remove()
	testActivityHistory(t, store, "usr_pghistory")

	// The open-flag count stays cheap only while the index predicate and the
	// query are spelled the same.
	conn, err := store.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	defer conn.Exec(ctx, `RESET enable_seqscan`)
	rows, err := conn.Query(ctx, `EXPLAIN SELECT count(*) FROM tool_calls WHERE triage = '' AND `+guardFlagged)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	plan := ""
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan += line + "\n"
	}
	if !strings.Contains(plan, "tool_calls_open_flags_idx") {
		t.Fatalf("open flags are not read from their index:\n%s", plan)
	}
}
