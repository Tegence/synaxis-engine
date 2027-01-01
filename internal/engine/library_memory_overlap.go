package engine

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Overlap between a memory waiting for review and the active memories of the
// same agent. It compares words, not meaning: it can say that two statements
// share most of their words, never that they agree or contradict each other.
// The reviewer decides that.

const (
	libraryMemoryOverlapSame    = "same"
	libraryMemoryOverlapSimilar = "similar"

	// libraryMemoryOverlapCompared bounds how many of an agent's newest active
	// memories one statement is compared with.
	libraryMemoryOverlapCompared = 500
	libraryMemoryOverlapMatches  = 5
	libraryMemoryReplacesMax     = 10
)

// libraryMemoryCommonWords carry no subject of their own, so sharing them
// does not make two statements overlap.
var libraryMemoryCommonWords = func() map[string]struct{} {
	words := strings.Fields(`a about after all also an and any are as at be because been before being but by can could did do does
for from had has have he her his how i if in into is it its may more most must no not of on only or our
she should so such than that the their them then there these they this those to too up us use was we were
what when where which who will with would you your`)
	out := make(map[string]struct{}, len(words))
	for _, word := range words {
		out[word] = struct{}{}
	}
	return out
}()

func libraryMemoryOverlapTerms(content string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, term := range libraryMemoryQueryTerms(content) {
		term = strings.Trim(term, "-_")
		if _, common := libraryMemoryCommonWords[term]; common || term == "" {
			continue
		}
		// "deploys" and "deploy" are the same word here.
		if len(term) > 3 && strings.HasSuffix(term, "s") && !strings.HasSuffix(term, "ss") {
			term = strings.TrimSuffix(term, "s")
		}
		out[term] = struct{}{}
	}
	return out
}

// libraryMemoryWording folds case, spacing, and a closing period only, so
// "same" still means the same words in the same order.
func libraryMemoryWording(content string) string {
	return strings.TrimRight(strings.Join(strings.Fields(strings.ToLower(content)), " "), ".")
}

type libraryMemoryComparable struct {
	wording string
	terms   map[string]struct{}
}

func comparableLibraryMemory(content string) libraryMemoryComparable {
	return libraryMemoryComparable{wording: libraryMemoryWording(content), terms: libraryMemoryOverlapTerms(content)}
}

// libraryMemoryOverlap returns how two statements overlap, "" for not at all,
// and the share of their words they have in common.
func libraryMemoryOverlap(left, right libraryMemoryComparable) (string, float64) {
	if left.wording == right.wording {
		return libraryMemoryOverlapSame, 1
	}
	small, large := left.terms, right.terms
	if len(small) > len(large) {
		small, large = large, small
	}
	shared := 0
	for term := range small {
		if _, ok := large[term]; ok {
			shared++
		}
	}
	if shared < 2 {
		return "", 0
	}
	ratio := 2 * float64(shared) / float64(len(small)+len(large))
	// A short statement that a longer one contains also overlaps, even though
	// most of the longer one's words are its own.
	contained := shared >= 3 && float64(shared) >= 0.8*float64(len(small))
	if ratio < 0.5 && !contained {
		return "", 0
	}
	return libraryMemoryOverlapSimilar, ratio
}

func libraryMemoryAwaitsApproval(memory LibraryMemory, now time.Time) bool {
	return (memory.State == LibraryMemoryStateProposed || memory.State == LibraryMemoryStateDisputed) &&
		!libraryMemoryEffectivelyExpired(memory, now)
}

func validateLibraryMemoryReplacements(memoryID, state string, replaces []LibraryMemoryReplacement) error {
	if len(replaces) == 0 {
		return nil
	}
	if state != LibraryMemoryStateActive {
		return &libraryMemoryRequestError{"only an approval can replace other memories"}
	}
	if len(replaces) > libraryMemoryReplacesMax {
		return &libraryMemoryRequestError{"too many memories to replace at once"}
	}
	seen := map[string]struct{}{memoryID: {}}
	for _, target := range replaces {
		if validateLibraryOpaqueRef("replaced memory", target.MemoryID, false) != nil ||
			validateLibraryOpaqueRef("replaced memory version", target.MemoryVersionID, false) != nil {
			return &libraryMemoryRequestError{"replaces requires memoryId and memoryVersionId"}
		}
		if _, repeated := seen[target.MemoryID]; repeated {
			return &libraryMemoryRequestError{"replaces must name different memories"}
		}
		seen[target.MemoryID] = struct{}{}
	}
	return nil
}

// libraryMemoryMayBeReplaced holds a replacement to the same agent: taking an
// active memory away from another agent is a separate decision.
func libraryMemoryMayBeReplaced(memory, old LibraryMemory, target LibraryMemoryReplacement, now time.Time) bool {
	return old.AgentSurfaceID == memory.AgentSurfaceID &&
		libraryMemoryIsRecallable(old, now) &&
		old.CurrentVersionID == target.MemoryVersionID &&
		old.UpdatedAt.Truncate(time.Microsecond).Equal(target.ExpectedUpdatedAt.Truncate(time.Microsecond))
}

// supersedeLibraryMemory records old as replaced by the memory that was just
// reviewed, by the same person at the same moment.
func supersedeLibraryMemory(old, by LibraryMemory) LibraryMemory {
	old.State, old.Trust, old.SupersededByMemoryID = LibraryMemoryStateSuperseded, by.Trust, by.ID
	old.ReviewedBy, old.ReviewedAt, old.UpdatedAt = by.ReviewedBy, by.ReviewedAt, by.ReviewedAt
	return old
}

type libraryMemoryListRow struct {
	LibraryMemory
	// Overlaps is present only for a memory waiting for approval on a review
	// page: how many of its agent's active memories share its wording.
	Overlaps *int `json:"overlaps,omitempty"`
}

func (c *ConsoleAPI) libraryMemoryPageOverlaps(ctx context.Context, filter LibraryMemoryListFilter, page LibraryConsoleMemoryPage, now time.Time) ([]libraryMemoryListRow, error) {
	rows := make([]libraryMemoryListRow, len(page.Memories))
	active := make(map[string][]libraryMemoryComparable)
	for index, memory := range page.Memories {
		rows[index].LibraryMemory = memory
		content, readable := page.Contents[memory.ID]
		if filter != LibraryMemoryFilterReview || !readable || !libraryMemoryAwaitsApproval(memory, now) {
			continue
		}
		known, loaded := active[memory.AgentSurfaceID]
		if !loaded {
			set, err := c.memoryStore.LibraryMemoryActiveForSurface(ctx, memory.AgentSurfaceID, libraryMemoryOverlapCompared, now)
			if err != nil {
				return nil, err
			}
			known = make([]libraryMemoryComparable, 0, len(set.Items))
			for _, item := range set.Items {
				known = append(known, comparableLibraryMemory(item.Version.Content))
			}
			active[memory.AgentSurfaceID] = known
		}
		statement, count := comparableLibraryMemory(content), 0
		for _, item := range known {
			if overlap, _ := libraryMemoryOverlap(statement, item); overlap != "" {
				count++
			}
		}
		rows[index].Overlaps = &count
	}
	return rows, nil
}

type libraryMemoryOverlapMatch struct {
	Memory  LibraryMemory `json:"memory"`
	Content string        `json:"content"`
	Overlap string        `json:"overlap"`
	// SharedWithAgents counts other agents that stop recalling this memory if
	// it is replaced.
	SharedWithAgents int `json:"sharedWithAgents"`
	ratio            float64
}

// handleLibraryMemoryOverlaps answers, for one exact version, which active
// memories of the same agent share its wording.
func (c *ConsoleAPI) handleLibraryMemoryOverlaps(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryMemoryAdministrator(w, r); !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	memory, found := c.memoryStore.LibraryMemory(r.Context(), r.PathValue("id"))
	if !found {
		writeLibraryError(w, ErrLibraryMemoryNotFound)
		return
	}
	version, found := c.memoryStore.LibraryMemoryVersion(r.Context(), memory.ID, memory.CurrentVersionID)
	if !found {
		writeLibraryError(w, errors.New("library memory statement is unreadable"))
		return
	}
	set, err := c.memoryStore.LibraryMemoryActiveForSurface(r.Context(), memory.AgentSurfaceID, libraryMemoryOverlapCompared, time.Now().UTC())
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	statement := comparableLibraryMemory(version.Content)
	matches := make([]libraryMemoryOverlapMatch, 0)
	for _, item := range set.Items {
		if item.Memory.ID == memory.ID {
			continue
		}
		overlap, ratio := libraryMemoryOverlap(statement, comparableLibraryMemory(item.Version.Content))
		if overlap == "" {
			continue
		}
		matches = append(matches, libraryMemoryOverlapMatch{
			Memory: item.Memory, Content: item.Version.Content, Overlap: overlap, SharedWithAgents: item.LiveGrants, ratio: ratio,
		})
	}
	// Items arrive newest first, which a stable sort keeps between equals.
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].Overlap != matches[j].Overlap {
			return matches[i].Overlap == libraryMemoryOverlapSame
		}
		return matches[i].ratio > matches[j].ratio
	})
	total := len(matches)
	if total > libraryMemoryOverlapMatches {
		matches = matches[:libraryMemoryOverlapMatches]
	}
	writeJSON(w, http.StatusOK, struct {
		MemoryVersionID string                      `json:"memoryVersionId"`
		Matches         []libraryMemoryOverlapMatch `json:"matches"`
		// Total counts every match, including the ones past the listed few.
		Total int `json:"total"`
		// Complete is false when some active memories could not be compared.
		Complete bool `json:"complete"`
	}{version.ID, matches, total, set.Complete})
}
