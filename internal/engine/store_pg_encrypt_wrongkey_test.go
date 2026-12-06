package engine

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

// A wrong key must fail before EncryptExisting writes anything, even when the
// only ciphertext that exposes it sits in a table migrated after a table that
// still holds plaintext. Runs in its own database so other tests' rows cannot
// supply an earlier canary.
func TestPgStoreEncryptExistingWrongKeyWritesNothing(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer admin.Close(ctx)
	dbName := "enc_wrongkey_" + newPgFixtureSuffix()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		t.Fatalf("create database: %v", err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)")
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	u.Path = "/" + dbName
	s, err := NewPgStore(ctx, u.String())
	if err != nil {
		t.Fatalf("NewPgStore: %v", err)
	}
	defer s.Close()

	// Plaintext secrets in the first migrated table (no cipher yet).
	if err := s.Upsert(ctx, Account{Name: "plain", URL: "https://mcp.example.com/mcp", AuthMode: "oauth", ClientID: "cid", AccessToken: "plain-token"}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	// Ciphertext under key 17 only in a later table.
	sealed, err := testCipher(t, 17).Encrypt("sealed error")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO tool_calls (ts,account,tool,ok,ms,error) VALUES (now(),'plain','t',false,1,$1)`, sealed); err != nil {
		t.Fatalf("insert sealed call: %v", err)
	}

	s.SetCipher(testCipher(t, 18))
	if err := s.EncryptExisting(ctx); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("EncryptExisting (wrong key) error = %v, want ErrInvalidCiphertext", err)
	}
	var token string
	if err := s.pool.QueryRow(ctx, `SELECT access_token FROM narthex_accounts WHERE name='plain'`).Scan(&token); err != nil {
		t.Fatal(err)
	}
	if token != "plain-token" {
		t.Fatalf("wrong key sealed an earlier table's plaintext: %q", token)
	}
}
