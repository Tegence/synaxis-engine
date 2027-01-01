package engine

import (
	"context"
	"testing"
	"time"
)

func TestPgWithdrawEndpointRetries(t *testing.T) {
	s := newPgRetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seed := func(suffix, slug, account, tool string) string {
		id := "retry-" + suffix + "-" + newApprovalID()
		p := testRetryCall(id, account, now.Add(-time.Hour))
		p.Connector = slug
		p.Tool = tool
		if err := s.LogPending(ctx, p); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ExpirePending(ctx, id, now.Add(-30*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.ApproveRetry(ctx, id, "platform:usr_admin", now.Add(-10*time.Minute)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	slug := "ep-" + newApprovalID()
	a1 := "linear-retry-a1-" + newApprovalID()
	a2 := "linear-retry-a2-" + newApprovalID()
	idTool := seed("tool", slug, a1, "save_issue")
	idOtherTool := seed("other-tool", slug, a1, "get_issue")
	idOtherAcct := seed("other-acct", slug, a2, "save_issue")

	if n, err := s.WithdrawEndpointRetries(ctx, slug, a1, []string{"save_issue"}, now); err != nil || n != 1 {
		t.Fatalf("WithdrawEndpointRetries(tool) = (%d, %v), want (1, nil)", n, err)
	}
	if p, _, _ := s.ApprovalCall(ctx, idTool); p.Retry.active(now) {
		t.Fatal("targeted tool retry stayed active")
	}
	if p, _, _ := s.ApprovalCall(ctx, idOtherTool); !p.Retry.active(now) {
		t.Fatal("sibling tool retry was withdrawn")
	}
	if n, err := s.WithdrawEndpointRetries(ctx, slug, a1, nil, now); err != nil || n != 1 {
		t.Fatalf("WithdrawEndpointRetries(account) = (%d, %v), want (1, nil)", n, err)
	}
	if p, _, _ := s.ApprovalCall(ctx, idOtherTool); p.Retry.active(now) {
		t.Fatal("account retry stayed active")
	}
	if p, _, _ := s.ApprovalCall(ctx, idOtherAcct); !p.Retry.active(now) {
		t.Fatal("other account retry was withdrawn")
	}
	if n, err := s.WithdrawEndpointRetries(ctx, slug, "", nil, now); err != nil || n != 1 {
		t.Fatalf("WithdrawEndpointRetries(all) = (%d, %v), want (1, nil)", n, err)
	}
	if p, _, _ := s.ApprovalCall(ctx, idOtherAcct); p.Retry.active(now) {
		t.Fatal("endpoint retry stayed active")
	}
}
