package engine

// The knowledge index is a derived, tenant-blind projection. It never grants
// access to source records. Only trusted source services can search it; they
// must reauthorize and hydrate every reference against their source of truth.
import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Limits per source. A search reads every live document of its source: 25,000
// of about 1 KB take well under a second, against the 5 seconds Praxis waits.
const (
	knowledgeMaxDocuments    = 25000
	knowledgeMaxTotalEntries = 50000
)

var knowledgeSourceID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,199}$`)
var knowledgeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./:-]{0,199}$`)
var ErrKnowledgeConflict = errors.New("knowledge version conflict")
var ErrKnowledgeCapacity = errors.New("knowledge index capacity reached")

type KnowledgeDocument struct {
	Source  string `json:"source"`
	ID      string `json:"id"`
	Version int64  `json:"version"`
	Title   string `json:"title,omitempty"`
	Text    string `json:"text,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
}
type KnowledgeReference struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
	Score   int    `json:"score"`
}
type KnowledgePage struct {
	Items []KnowledgeReference `json:"items"`
	Next  int                  `json:"next,omitempty"`
	Mode  string               `json:"mode"`
}
type KnowledgeStats struct {
	Source        string `json:"source"`
	LiveDocuments int    `json:"live_documents"`
	Tombstones    int    `json:"tombstones"`
	TotalEntries  int    `json:"total_entries"`
	MaxDocuments  int    `json:"max_documents"`
}
type KnowledgeCompactResult struct {
	Source            string `json:"source"`
	RemovedTombstones int    `json:"removed_tombstones"`
	LiveDocuments     int    `json:"live_documents"`
	Tombstones        int    `json:"tombstones"`
}
type KnowledgePurgeResult struct {
	Source  string `json:"source"`
	Removed int    `json:"removed"`
}
type KnowledgeStore interface {
	PutKnowledge(context.Context, KnowledgeDocument) error
	VisitKnowledge(context.Context, string, func(KnowledgeDocument) error) error
}
type KnowledgeLifecycleStore interface {
	KnowledgeStore
	KnowledgeStats(ctx context.Context, source string) (KnowledgeStats, error)
	CompactKnowledge(ctx context.Context, source string, beforeVersion int64) (KnowledgeCompactResult, error)
	PurgeKnowledge(ctx context.Context, source string) (KnowledgePurgeResult, error)
}

func (d KnowledgeDocument) valid() bool {
	return knowledgeSourceID.MatchString(d.Source) && knowledgeID.MatchString(d.ID) && d.Version > 0 && len(d.Title) <= 2000 && len(d.Text) <= 65536 && (!d.Deleted || d.Title == "" && d.Text == "")
}
func knowledgeDigest(d KnowledgeDocument) string {
	b, _ := json.Marshal(d)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func knowledgeSigningKey(token string) []byte {
	if token == "" {
		return nil
	}
	h := hmac.New(sha256.New, []byte(token))
	h.Write([]byte("synaxis/knowledge/v1"))
	return h.Sum(nil)
}
func knowledgeToken(key []byte, source string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(source))
	return hex.EncodeToString(h.Sum(nil))
}

func (c *ConsoleAPI) knowledgeRoutes(mux consoleMux) {
	// Credential issuance uses the control boundary and bypasses response replay
	// persistence. Rotating the engine admin secret revokes all source tokens.
	mux.HandleFunc("POST /control/v1/knowledge/sources/{source}/credential", c.controlV1Credential(func(w http.ResponseWriter, r *http.Request) {
		source := r.PathValue("source")
		if c.actorVerifier != nil {
			actor, ok := c.connectionNamespaceActor(r)
			if !ok || actor.Role != "service" || actor.UserID != platformServiceActorID {
				writeControlProblem(w, http.StatusForbidden, controlCodeForbidden, "source credentials require the Platform service")
				return
			}
		}
		if !knowledgeSourceID.MatchString(source) || len(c.knowledgeKey) == 0 {
			http.Error(w, "invalid source", 400)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"source": source, "token": knowledgeToken(c.knowledgeKey, source)})
	}))
	mux.HandleFunc("DELETE /control/v1/knowledge/sources/{source}", c.controlV1Credential(func(w http.ResponseWriter, r *http.Request) {
		source := r.PathValue("source")
		if c.actorVerifier != nil {
			actor, ok := c.connectionNamespaceActor(r)
			if !ok || actor.Role != "service" || actor.UserID != platformServiceActorID {
				writeControlProblem(w, http.StatusForbidden, controlCodeForbidden, "source purge requires the Platform service")
				return
			}
		}
		if !knowledgeSourceID.MatchString(source) || len(c.knowledgeKey) == 0 {
			http.Error(w, "invalid source", 400)
			return
		}
		lifecycle, ok := c.store.(KnowledgeLifecycleStore)
		if !ok {
			http.Error(w, "index unavailable", 503)
			return
		}
		res, err := lifecycle.PurgeKnowledge(r.Context(), source)
		if err != nil {
			http.Error(w, "index unavailable", 503)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	}))
	mux.HandleFunc("PUT /knowledge/v1/sources/{source}/documents", c.knowledgeHandler(false))
	mux.HandleFunc("POST /knowledge/v1/sources/{source}/search", c.knowledgeHandler(true))
	mux.HandleFunc("GET /knowledge/v1/sources/{source}/stats", c.knowledgeLifecycleHandler("stats"))
	mux.HandleFunc("POST /knowledge/v1/sources/{source}/compact", c.knowledgeLifecycleHandler("compact"))
	mux.HandleFunc("DELETE /knowledge/v1/sources/{source}", c.knowledgeLifecycleHandler("purge"))
}

func (c *ConsoleAPI) knowledgeLifecycleHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		source := r.PathValue("source")
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || !knowledgeSourceID.MatchString(source) || len(c.knowledgeKey) == 0 || subtle.ConstantTimeCompare([]byte(token), []byte(knowledgeToken(c.knowledgeKey, source))) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		lifecycle, ok := c.store.(KnowledgeLifecycleStore)
		if !ok {
			http.Error(w, "index unavailable", 503)
			return
		}
		switch op {
		case "stats":
			stats, err := lifecycle.KnowledgeStats(r.Context(), source)
			if err != nil {
				http.Error(w, "index unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(stats)
		case "compact":
			var input struct {
				BeforeVersion int64 `json:"before_version"`
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
			if err != nil || len(body) > 4096 {
				http.Error(w, "invalid compact request", 400)
				return
			}
			if len(strings.TrimSpace(string(body))) > 0 {
				dec := json.NewDecoder(strings.NewReader(string(body)))
				dec.DisallowUnknownFields()
				if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.BeforeVersion < 0 {
					http.Error(w, "invalid compact request", 400)
					return
				}
			}
			res, err := lifecycle.CompactKnowledge(r.Context(), source, input.BeforeVersion)
			if err != nil {
				http.Error(w, "index unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		case "purge":
			res, err := lifecycle.PurgeKnowledge(r.Context(), source)
			if err != nil {
				http.Error(w, "index unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
		}
	}
}
func (c *ConsoleAPI) knowledgeHandler(search bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		source := r.PathValue("source")
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || !knowledgeSourceID.MatchString(source) || len(c.knowledgeKey) == 0 || subtle.ConstantTimeCompare([]byte(token), []byte(knowledgeToken(c.knowledgeKey, source))) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		data, ok := c.store.(KnowledgeStore)
		if !ok {
			http.Error(w, "index unavailable", 503)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
		decoder.DisallowUnknownFields()
		if search {
			var input struct {
				Query  string `json:"query"`
				Offset int    `json:"offset"`
			}
			if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || len(strings.TrimSpace(input.Query)) < 2 || len(input.Query) > 100 || input.Offset < 0 || input.Offset > knowledgeMaxDocuments {
				http.Error(w, "invalid query", 400)
				return
			}
			page, err := searchKnowledge(r.Context(), data, source, input.Query, input.Offset)
			if err != nil {
				http.Error(w, "index unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(page)
			return
		}
		var document KnowledgeDocument
		if decoder.Decode(&document) != nil || decoder.Decode(new(any)) != io.EOF || document.Source != source || !document.valid() {
			http.Error(w, "invalid document", 400)
			return
		}
		err := data.PutKnowledge(r.Context(), document)
		if errors.Is(err, ErrKnowledgeConflict) {
			http.Error(w, "version conflict", 409)
			return
		}
		if errors.Is(err, ErrKnowledgeCapacity) {
			http.Error(w, "index capacity reached", 507)
			return
		}
		if err != nil {
			http.Error(w, "index unavailable", 503)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
func knowledgeWordCounts(text string) map[string]int {
	counts := map[string]int{}
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }) {
		counts[w]++
	}
	return counts
}

func knowledgePrefixMatches(words map[string]int, term string) int {
	if len(term) < 4 {
		return 0
	}
	best := 0
	for w, n := range words {
		if len(w) > len(term) && strings.HasPrefix(w, term) {
			best += n
		}
	}
	return best
}

func searchKnowledge(ctx context.Context, store KnowledgeStore, source, query string, offset int) (KnowledgePage, error) {
	terms := strings.FieldsFunc(strings.ToLower(query), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
	page := KnowledgePage{Items: []KnowledgeReference{}, Mode: "keyword"}
	if len(terms) == 0 {
		return page, nil
	}
	phrase := strings.Join(terms, " ")
	type candidateDoc struct {
		id         string
		version    int64
		title      string
		body       string
		titleWords map[string]int
		bodyWords  map[string]int
		bodyLen    int
	}
	var docs []candidateDoc
	docFreq := make([]int, len(terms))
	totalDocs := 0
	err := store.VisitKnowledge(ctx, source, func(d KnowledgeDocument) error {
		if d.Deleted {
			return nil
		}
		totalDocs++
		title, body := strings.ToLower(d.Title), strings.ToLower(d.Text)
		// Most documents miss a term, so words are counted only for the ones
		// that hold them all: counting is most of the cost of a search.
		allMatch := true
		for i, term := range terms {
			if strings.Contains(title, term) || strings.Contains(body, term) {
				docFreq[i]++
			} else {
				allMatch = false
			}
		}
		if !allMatch {
			return nil
		}
		titleWords, bodyWords := knowledgeWordCounts(title), knowledgeWordCounts(body)
		bodyLen := 0
		for _, n := range bodyWords {
			bodyLen += n
		}
		docs = append(docs, candidateDoc{
			id: d.ID, version: d.Version, title: title, body: body,
			titleWords: titleWords, bodyWords: bodyWords, bodyLen: bodyLen,
		})
		return nil
	})
	if err != nil {
		return page, err
	}
	if len(docs) == 0 {
		return page, nil
	}
	hits := make([]KnowledgeReference, 0, len(docs))
	for _, doc := range docs {
		var rawScore float64
		// Light length normalization keeps short, focused docs ahead of huge dumps.
		lenFactor := 1.0 / (1.0 + 0.002*float64(doc.bodyLen))
		for i, term := range terms {
			// BM25-style IDF weight: rarer terms across the source corpus weigh more.
			idf := 1.0 + math.Log(1.0+float64(totalDocs-docFreq[i]+1)/float64(docFreq[i]+1))
			var tf float64
			if n := doc.titleWords[term]; n > 0 {
				tf += 12.0 + float64(min((n-1)*2, 6))
			} else if n := knowledgePrefixMatches(doc.titleWords, term); n > 0 {
				tf += 8.0
			} else if strings.Contains(doc.title, term) {
				tf += 6.0
			}
			if n := doc.bodyWords[term]; n > 0 {
				tf += (4.0 + float64(min(n-1, 4))) * lenFactor
			} else if n := knowledgePrefixMatches(doc.bodyWords, term); n > 0 {
				tf += 3.0 * lenFactor
			} else if strings.Contains(doc.body, term) {
				tf += 2.0 * lenFactor
			}
			rawScore += tf * idf
		}
		if len(terms) > 1 {
			if strings.Contains(doc.title, phrase) {
				rawScore += 18.0
			} else if strings.Contains(doc.body, phrase) {
				rawScore += 6.0 * lenFactor
			}
		}
		score := int(math.Round(rawScore * 10))
		if score < 1 {
			score = 1
		}
		hits = append(hits, KnowledgeReference{doc.id, doc.version, score})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score == hits[j].Score {
			return hits[i].ID < hits[j].ID
		}
		return hits[i].Score > hits[j].Score
	})
	if offset >= len(hits) {
		return page, nil
	}
	end := min(offset+100, len(hits))
	page.Items = hits[offset:end]
	if end < len(hits) {
		page.Next = end
	}
	return page, nil
}
