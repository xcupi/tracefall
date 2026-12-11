package api

import (
	"context"
	"encoding/json"
	"sync"

	"tracefall/internal/model"
	"tracefall/internal/store"
)

// Keep only one case's derived models, never evidence/detail bodies. Serialized
// storage both bounds retained bytes and makes every caller own its arrays.
const investigationCacheBytes = 4 << 20
const investigationCacheFlights = 8

type investigationModelFlight struct {
	done   chan struct{}
	models []byte                // immutable; held only by already-waiting requests
	parsed []model.Investigation // immutable snapshot matching models; avoids json.Unmarshal on warm reads
	token  store.ChangeToken
}

type investigationModelCache struct {
	mu      sync.Mutex
	caseID  string
	token   store.ChangeToken
	models  []byte
	parsed  []model.Investigation
	flights map[string]*investigationModelFlight
	changed chan struct{}
}

func cloneStrings(src []string) []string {
	if src == nil {
		return nil
	}
	dst := make([]string, len(src))
	copy(dst, src)
	return dst
}

func cloneInvestigations(src []model.Investigation) []model.Investigation {
	if src == nil {
		return nil
	}
	dst := make([]model.Investigation, len(src))
	for i, inv := range src {
		inv.Hosts = cloneStrings(inv.Hosts)
		inv.Users = cloneStrings(inv.Users)
		inv.EventIDs = cloneStrings(inv.EventIDs)
		inv.FindingIDs = cloneStrings(inv.FindingIDs)
		inv.CorrelationIDs = cloneStrings(inv.CorrelationIDs)
		inv.Techniques = cloneStrings(inv.Techniques)
		inv.Tactics = cloneStrings(inv.Tactics)
		inv.CollectionIDs = cloneStrings(inv.CollectionIDs)
		inv.SourceFileIDs = cloneStrings(inv.SourceFileIDs)
		inv.ScoreRationale = cloneStrings(inv.ScoreRationale)
		dst[i] = inv
	}
	return dst
}

type caseSummaryCache struct {
	mu      sync.Mutex
	caseID  string
	token   store.ChangeToken
	summary Summary
	valid   bool
}

func cloneIntMap(src map[string]int) map[string]int {
	if src == nil {
		return nil
	}
	dst := make(map[string]int, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneSummary(s Summary) Summary {
	s.SeverityCounts = cloneIntMap(s.SeverityCounts)
	s.InvestigationSeverityCounts = cloneIntMap(s.InvestigationSeverityCounts)
	return s
}

func (c *caseSummaryCache) get(ctx context.Context, caseID string, revision func(context.Context) (store.ChangeToken, error), build func() (Summary, error)) (Summary, error) {
	if err := ctx.Err(); err != nil {
		return Summary{}, err
	}
	token, err := revision(ctx)
	if err != nil {
		return Summary{}, err
	}
	c.mu.Lock()
	if c.valid && c.caseID == caseID && c.token == token {
		out := cloneSummary(c.summary)
		c.mu.Unlock()
		return out, ctx.Err()
	}
	c.mu.Unlock()

	out, err := build()
	if err != nil {
		return Summary{}, err
	}
	if err := ctx.Err(); err != nil {
		return Summary{}, err
	}
	after, err := revision(ctx)
	if err != nil {
		return Summary{}, err
	}
	if after == token {
		snap := cloneSummary(out)
		c.mu.Lock()
		c.caseID, c.token, c.summary, c.valid = caseID, token, snap, true
		c.mu.Unlock()
	}
	return out, nil
}

type eventFacetsCache struct {
	mu     sync.Mutex
	caseID string
	token  store.ChangeToken
	facets store.EventFacets
	valid  bool
}

func cloneEventFacets(f store.EventFacets) store.EventFacets {
	f.ArtifactTypes = append([]string(nil), f.ArtifactTypes...)
	f.EventTypes = append([]string(nil), f.EventTypes...)
	f.Hosts = append([]string(nil), f.Hosts...)
	f.Users = append([]string(nil), f.Users...)
	f.Processes = append([]string(nil), f.Processes...)
	f.Collections = append([]string(nil), f.Collections...)
	return f
}

func (c *eventFacetsCache) get(ctx context.Context, caseID string, revision func(context.Context) (store.ChangeToken, error), build func() (store.EventFacets, error)) (store.EventFacets, error) {
	if err := ctx.Err(); err != nil {
		return store.EventFacets{}, err
	}
	token, err := revision(ctx)
	if err != nil {
		return store.EventFacets{}, err
	}
	c.mu.Lock()
	if c.valid && c.caseID == caseID && c.token == token {
		out := cloneEventFacets(c.facets)
		c.mu.Unlock()
		return out, ctx.Err()
	}
	c.mu.Unlock()

	out, err := build()
	if err != nil {
		return store.EventFacets{}, err
	}
	if err := ctx.Err(); err != nil {
		return store.EventFacets{}, err
	}
	after, err := revision(ctx)
	if err != nil {
		return store.EventFacets{}, err
	}
	if after == token {
		snap := cloneEventFacets(out)
		c.mu.Lock()
		c.caseID, c.token, c.facets, c.valid = caseID, token, snap, true
		c.mu.Unlock()
	}
	return out, nil
}

type caseIOCsCache struct {
	mu     sync.Mutex
	caseID string
	token  store.ChangeToken
	resp   CaseIOCsResponse
	valid  bool
}

func cloneCaseIOCs(r CaseIOCsResponse) CaseIOCsResponse {
	r.Counts = cloneIntMap(r.Counts)
	if r.IOCs != nil {
		dst := make([]IOC, len(r.IOCs))
		for i, item := range r.IOCs {
			item.FindingIDs = append([]string(nil), item.FindingIDs...)
			item.FindingTitles = append([]string(nil), item.FindingTitles...)
			dst[i] = item
		}
		r.IOCs = dst
	}
	return r
}

func (c *caseIOCsCache) get(ctx context.Context, caseID string, revision func(context.Context) (store.ChangeToken, error), build func() (CaseIOCsResponse, error)) (CaseIOCsResponse, error) {
	if err := ctx.Err(); err != nil {
		return CaseIOCsResponse{}, err
	}
	token, err := revision(ctx)
	if err != nil {
		return CaseIOCsResponse{}, err
	}
	c.mu.Lock()
	if c.valid && c.caseID == caseID && c.token == token {
		out := cloneCaseIOCs(c.resp)
		c.mu.Unlock()
		return out, ctx.Err()
	}
	c.mu.Unlock()

	out, err := build()
	if err != nil {
		return CaseIOCsResponse{}, err
	}
	if err := ctx.Err(); err != nil {
		return CaseIOCsResponse{}, err
	}
	after, err := revision(ctx)
	if err != nil {
		return CaseIOCsResponse{}, err
	}
	if after == token {
		snap := cloneCaseIOCs(out)
		c.mu.Lock()
		c.caseID, c.token, c.resp, c.valid = caseID, token, snap, true
		c.mu.Unlock()
	}
	return out, nil
}

// eventLinksIndex is an immutable per-case reverse lookup from event ID to the
// findings and correlations that cite it. Caching this index avoids running
// SQLite json_each() over multi-megabyte correlation event_ids_json arrays on
// every timeline page request.
type eventLinksIndex struct {
	findings     map[string][]FindingRef
	correlations map[string][]CorrelationRef
}

type eventLinksCache struct {
	mu     sync.Mutex
	caseID string
	token  store.ChangeToken
	idx    *eventLinksIndex
}

func (c *eventLinksCache) get(ctx context.Context, caseID string, revision func(context.Context) (store.ChangeToken, error), build func() (*eventLinksIndex, error)) (*eventLinksIndex, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := revision(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.idx != nil && c.caseID == caseID && c.token == token {
		idx := c.idx
		c.mu.Unlock()
		return idx, ctx.Err()
	}
	c.mu.Unlock()

	idx, err := build()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	after, err := revision(ctx)
	if err != nil {
		return nil, err
	}
	if after == token {
		c.mu.Lock()
		c.caseID, c.token, c.idx = caseID, token, idx
		c.mu.Unlock()
	}
	return idx, nil
}

func (c *investigationModelCache) get(ctx context.Context, caseID string, revision func(context.Context) (store.ChangeToken, error), build func() ([]model.Investigation, error)) ([]model.Investigation, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		token, err := revision(ctx)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.models != nil && c.caseID == caseID && c.token == token {
			parsed := c.parsed
			c.mu.Unlock()
			out := cloneInvestigations(parsed)
			return out, ctx.Err()
		}
		if flight := c.flights[caseID]; flight != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-flight.done:
				// Deliver the completed flight even if another case evicted the
				// single cache entry, or these models exceed the retention cap.
				// Revalidate: a write may have committed while this waiter slept.
				if flight.models != nil {
					now, err := revision(ctx)
					if err != nil {
						return nil, err
					}
					if now == flight.token {
						out := cloneInvestigations(flight.parsed)
						return out, ctx.Err()
					}
				}
				continue
			}
		}
		// Bound even the number of retained cold-case keys. Waiting callers hold
		// no cache mutex; unrelated cases can compute independently up to this cap.
		if len(c.flights) >= investigationCacheFlights {
			changed := c.changed
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-changed:
				continue
			}
		}
		if c.flights == nil {
			c.flights = make(map[string]*investigationModelFlight)
		}
		if c.changed == nil {
			c.changed = make(chan struct{})
		}
		flight := &investigationModelFlight{done: make(chan struct{})}
		c.flights[caseID] = flight
		c.mu.Unlock()

		// The leader owns its request context. Cancelled/failed leaders publish
		// nothing; waiters retry with their own context, not the leader's error.
		out, err := build()
		var data []byte
		var snap []model.Investigation
		if err == nil {
			err = ctx.Err()
		}
		if err == nil {
			after, e := revision(ctx)
			if e != nil {
				err = e
			} else if after == token {
				data, err = json.Marshal(out)
				if err == nil {
					snap = cloneInvestigations(out)
				}
			}
		}
		c.mu.Lock()
		if err == nil {
			err = ctx.Err()
		}
		if err == nil && len(data) > 0 {
			flight.models, flight.parsed, flight.token = data, snap, token
			if len(data) <= investigationCacheBytes {
				c.caseID, c.token, c.models, c.parsed = caseID, token, data, snap
			}
		}
		delete(c.flights, caseID)
		close(flight.done)
		close(c.changed)
		c.changed = make(chan struct{})
		c.mu.Unlock()
		return out, err
	}
}
