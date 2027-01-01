package engine

import (
	"context"
	"slices"
	"strings"
	"time"
)

var _ ToolReviewStore = (*FileStore)(nil)

// Reviews are replaced, never edited in place, so a returned one stays valid.

func (s *FileStore) toolReviewIndexLocked(account string) int {
	return slices.IndexFunc(s.toolReviews, func(review ToolReview) bool { return review.Account == account })
}

func (s *FileStore) ToolReview(_ context.Context, account string) (ToolReview, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.toolReviewIndexLocked(account); i >= 0 {
		return s.toolReviews[i], true, nil
	}
	return ToolReview{}, false, nil
}

func (s *FileStore) ToolReviews(_ context.Context) ([]ToolReview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.toolReviews)
	slices.SortFunc(out, func(a, b ToolReview) int { return strings.Compare(a.Account, b.Account) })
	return out, nil
}

func (s *FileStore) saveToolReviewLocked(review ToolReview) error {
	before := s.toolReviews
	next := slices.Clone(before)
	if i := s.toolReviewIndexLocked(review.Account); i >= 0 {
		next[i] = review
	} else {
		next = append(next, review)
	}
	s.toolReviews = next
	if err := s.saveLocked(); err != nil {
		s.toolReviews = before
		return err
	}
	return nil
}

func (s *FileStore) accountIncarnationLocked(name, incarnationID string) *Account {
	for _, account := range s.accounts {
		if account != nil && account.Name == name && incarnationID != "" && account.IncarnationID == incarnationID {
			return account
		}
	}
	return nil
}

func (s *FileStore) ObserveTools(_ context.Context, account, incarnationID string, tools map[string]ToolDefinition, at time.Time) (ToolReview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accountIncarnationLocked(account, incarnationID)
	if a == nil {
		return ToolReview{}, ErrAccountIncarnation
	}
	at = at.UTC().Truncate(time.Microsecond)
	i := s.toolReviewIndexLocked(account)
	if i < 0 || s.toolReviews[i].IncarnationID != incarnationID {
		review := ToolReview{Account: account, IncarnationID: incarnationID, Accepted: tools, Seen: tools, SeenAt: at, ReviewedAt: at}
		return review, s.saveToolReviewLocked(review)
	}
	review := s.toolReviews[i]
	if at.Before(review.SeenAt) || sameToolDefinitions(review.Seen, tools) {
		return review, nil
	}
	review, withheld := review.observe(tools, at)
	before := a.Revision
	if withheld {
		a.Revision++
	}
	if err := s.saveToolReviewLocked(review); err != nil {
		a.Revision = before
		return ToolReview{}, err
	}
	return review, nil
}

func (s *FileStore) DecideToolReview(_ context.Context, account, incarnationID string, decision ToolReviewDecision) (ToolReview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accountIncarnationLocked(account, incarnationID)
	if a == nil {
		return ToolReview{}, ErrAccountIncarnation
	}
	i := s.toolReviewIndexLocked(account)
	if i < 0 || s.toolReviews[i].IncarnationID != incarnationID {
		return ToolReview{}, ErrToolReviewMissing
	}
	next, reproject, err := s.toolReviews[i].decide(decision)
	if err != nil {
		return ToolReview{}, err
	}
	if !next.holdChanged && next.acceptedChanges == 0 {
		return next, nil
	}
	before := a.Revision
	if reproject {
		a.Revision++
	}
	if err := s.saveToolReviewLocked(next); err != nil {
		a.Revision = before
		return ToolReview{}, err
	}
	return next, nil
}
