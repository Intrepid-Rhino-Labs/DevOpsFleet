package server

import (
	"context"
	"errors"
	"log"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/leases"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Slots is slots.json, read and written under one lock. See package leases for the rules.
type Slots struct {
	Dir store.Dir
	Now func() float64 // Unix seconds; nil means the clock

	mu sync.Mutex
}

func (sl *Slots) now() float64 {
	if sl.Now != nil {
		return sl.Now()
	}
	return float64(time.Now().UnixNano()) / 1e9
}

func (sl *Slots) path() string { return sl.Dir.Path("slots.json") }

// load reads the state; a missing or damaged file is an empty one, as fleet-api.py read it.
func (sl *Slots) load() *leases.State {
	st := &leases.State{}
	if _, err := store.Load(sl.path(), st); err != nil {
		st = &leases.State{}
	}
	st.Normalize()
	return st
}

func (sl *Slots) save(st *leases.State) error { return store.Save(sl.path(), st, 0o600) }

// reachable is who may reach which slot port now, for the gateway.
func (s *Server) reachable() map[int]leases.Reach {
	ids, err := s.activeIDs()
	if err != nil {
		return nil
	}
	s.Slots.mu.Lock()
	defer s.Slots.mu.Unlock()
	return s.Slots.load().Reachable(ids, s.Slots.now())
}

func (s *Server) activeIDs() ([]string, error) {
	ms, err := s.Registry.Active()
	if err != nil {
		return nil, err
	}
	ms = lending(ms)
	ids := make([]string, len(ms))
	for i, m := range ms {
		ids[i] = m.ID
	}
	return ids, nil
}

// lending is the Macs that may lend slots. No other's report is taken for an offer or a lease.
func lending(ms []*machines.Machine) []*machines.Machine {
	return slices.DeleteFunc(slices.Clone(ms), func(m *machines.Machine) bool { return !machines.Managed(m.ModeOf()) })
}

// macStatus is a Mac's /status through its tunnel, or nil when it doesn't answer.
func (s *Server) macStatus(ctx context.Context, m *machines.Machine) map[string]any {
	if s.StatusOf != nil {
		return s.StatusOf(ctx, m)
	}
	if !s.Gateway.Online(m.Ports().Web) {
		return nil
	}
	return s.agentGet(ctx, m, "status")
}

// refreshSlots reads every active Mac's /status, then applies offers and lease states, ends the leases of
// Macs unseen for OfflineGrace and sweeps. Refreshes overlap, since the statuses are read outside the
// lock, so a status read before the newest one applied for its Mac is left out: an older one could miss
// a lease the Mac took up since, and end it.
func (s *Server) refreshSlots(ctx context.Context) (*leases.State, error) {
	ms, err := s.Registry.Active()
	if err != nil {
		return nil, err
	}
	ms = lending(ms)
	readAt := s.Slots.now()
	stats := make([]map[string]any, len(ms))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, m := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			stats[i] = s.macStatus(ctx, m)
		}()
	}
	wg.Wait()
	ids := make([]string, len(ms))
	for i, m := range ms {
		ids[i] = m.ID
	}
	return s.changeSlots(ids, func(st *leases.State, now float64) error {
		for i, m := range ms {
			if stats[i] != nil {
				if last, ok := st.Reported[m.ID]; ok && readAt < last {
					continue
				}
				st.Reported[m.ID] = readAt
				st.ApplyReport(m.ID, stats[i], now)
			} else {
				st.MacOffline(m.ID, now)
			}
		}
		return nil
	})
}

// updateSlots runs change on the saved state after a sweep, then saves.
func (s *Server) updateSlots(change func(st *leases.State, now float64) error) (*leases.State, error) {
	ids, err := s.activeIDs()
	if err != nil {
		return nil, err
	}
	return s.changeSlots(ids, change)
}

// changeSlots runs change and a sweep under the lock and saves. When who may reach which slot port
// changed, the gateway rechecks every login at once.
func (s *Server) changeSlots(active []string, change func(st *leases.State, now float64) error) (*leases.State, error) {
	s.Slots.mu.Lock()
	st := s.Slots.load()
	now := s.Slots.now()
	before := st.Reachable(active, now)
	st.Sweep(active, now)
	err := change(st, now)
	st.Sweep(active, now)
	var saveErr error
	if err == nil || isRefusal(err) {
		saveErr = s.Slots.save(st)
	}
	after := st.Reachable(active, now)
	s.Slots.mu.Unlock()
	if !maps.Equal(before, after) {
		s.Gateway.Recheck()
	}
	if saveErr != nil {
		return nil, saveErr
	}
	return st, err
}

func isRefusal(err error) bool {
	var r *leases.Refusal
	return errors.As(err, &r)
}

// slotsError answers a refusal with its code, and anything else as a server error.
func slotsError(w http.ResponseWriter, err error, view map[string]any) {
	var r *leases.Refusal
	if errors.As(err, &r) {
		body := map[string]any{}
		maps.Copy(body, view)
		body["error"] = r.Msg
		httpx.Reply(w, r.Code, body)
		return
	}
	httpx.Error(w, err)
}

// RunRefresh refreshes the slots and offload pairs every 30 s until ctx ends, so renewals, offline Macs and
// notices end leases unprompted, old offload requests expire and pairs of Macs replaced unseen end; then it
// rechecks every login, since a lease past its renewal may no longer be reached.
func (s *Server) RunRefresh(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := s.refreshSlots(ctx); err != nil {
			log.Printf("fleet-relay: slots refresh failed: %v", err)
		}
		s.refreshOffload()
		s.Gateway.Recheck()
	}
}

// consumer is the consumer whose key is in the Authorization header, or nil after replying 401.
func (s *Server) consumer(w http.ResponseWriter, r *http.Request) *leases.Consumer {
	auth := r.Header.Get("Authorization")
	var c *leases.Consumer
	if len(auth) > 7 && auth[:7] == "Bearer " {
		s.Slots.mu.Lock()
		c = s.Slots.load().ByKey(auth[7:])
		s.Slots.mu.Unlock()
	}
	if c == nil {
		httpx.Error(w, httpx.Fail(401, "a consumer key is required"))
	}
	return c
}

func (s *Server) slotsList(w http.ResponseWriter, r *http.Request) {
	c := s.consumer(w, r)
	if c == nil {
		return
	}
	st, err := s.refreshSlots(r.Context())
	if err != nil {
		httpx.Error(w, err)
		return
	}
	ms, err := s.Registry.Active()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	now := s.Slots.now()
	offers := []map[string]any{}
	for _, m := range ms {
		o := st.Offers[m.ID]
		if o == nil || !st.Online(m.ID, now) {
			continue
		}
		kinds := map[string]any{}
		for k, caps := range o.Kinds {
			if !leases.MayLease(c, k) {
				continue
			}
			view := map[string]any{"available": caps.Available, "free": st.Free(m.ID, k)}
			for f, n := range caps.Max {
				view[f] = n
			}
			if caps.WhyNot != nil {
				view["why_not"] = *caps.WhyNot
			}
			kinds[k] = view
		}
		if len(kinds) > 0 {
			offers = append(offers, map[string]any{"machine_id": m.ID, "label": m.Label, "kinds": kinds,
				"available": o.Available, "why_not": o.WhyNot})
		}
	}
	mine := []map[string]any{}
	for _, l := range st.Leases {
		if l.Holder.Consumer == c.Name {
			mine = append(mine, l.View())
		}
	}
	httpx.Reply(w, 200, map[string]any{
		"relay":  map[string]any{"host": hostOnly(s.Host), "port": s.SSHPort, "user": "slots", "host_key": s.HostKey},
		"offers": offers, "leases": mine})
}

func (s *Server) leaseCreate(w http.ResponseWriter, r *http.Request) {
	c := s.consumer(w, r)
	if c == nil {
		return
	}
	var b struct {
		Kind   any `json:"kind"`
		Label  any `json:"label"`
		Pubkey any `json:"pubkey"`
		Size   any `json:"size"`
	}
	if err := httpx.ReadJSON(r, httpx.MaxBody, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	kind, _ := b.Kind.(string)
	if kind != "linux" && kind != "macos" {
		httpx.Error(w, httpx.Fail(400, "kind must be linux or macos"))
		return
	}
	if !leases.MayLease(c, kind) {
		msg := "this consumer may not lease " + kind + " slots"
		if kind == "macos" && containsStr(c.Kinds, "macos") {
			msg = "macOS slots go only to the fleet's own team, and this consumer isn't marked as it"
		}
		httpx.Error(w, httpx.Fail(403, msg))
		return
	}
	var size map[string]int
	if !(kind == "macos" && b.Size == nil) { // a macOS slot's size is optional
		if size = leases.ParseSize(b.Size); size == nil {
			httpx.Error(w, httpx.Fail(400, "size must be {cpus, memory_gib, disk_gib}, whole numbers"))
			return
		}
	}
	label, _ := b.Label.(string)
	if !machines.PlainText(label) {
		httpx.Error(w, httpx.Fail(400, "label must be short printable text"))
		return
	}
	pubkey, _ := b.Pubkey.(string)
	if !machines.Ed25519.MatchString(pubkey) {
		httpx.Error(w, httpx.Fail(400, "pubkey must be a bare ssh-ed25519 key"))
		return
	}
	if _, err := s.refreshSlots(r.Context()); err != nil { // fresh offers and lease states before placing
		httpx.Error(w, err)
		return
	}
	ids, err := s.activeIDs()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	var granted *leases.Lease
	if _, err := s.changeSlots(ids, func(st *leases.State, now float64) (err error) {
		granted, err = st.Grant(c, kind, size, label, pubkey, ids, now)
		return err
	}); err != nil {
		slotsError(w, err, nil)
		return
	}
	httpx.Reply(w, 201, granted.View())
}

// leaseChange renews or releases one of the consumer's own leases.
func (s *Server) leaseChange(renew bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := s.consumer(w, r)
		if c == nil {
			return
		}
		var l *leases.Lease
		_, err := s.updateSlots(func(st *leases.State, now float64) (err error) {
			l, err = st.Change(c, r.PathValue("id"), renew, now)
			return err
		})
		if err != nil {
			var view map[string]any
			if l != nil {
				view = l.View()
			}
			slotsError(w, err, view)
			return
		}
		httpx.Reply(w, 200, l.View())
	}
}

// agentLeases: a Mac's agent, with its agent key, reads the live leases on that Mac and whether the relay
// would place a new one there. A lease missing from the list has ended, and the agent stops it. No lease
// and no offer tell a pausing Mac that the relay has seen it drain.
func (s *Server) agentLeases(w http.ResponseWriter, r *http.Request) {
	m := s.agentMachine(w, r)
	if m == nil {
		return
	}
	if !s.managed(w, m) {
		return
	}
	st, err := s.updateSlots(func(*leases.State, float64) error { return nil })
	if err != nil {
		httpx.Error(w, err)
		return
	}
	live := []map[string]any{}
	for _, l := range st.Live(m.ID) {
		live = append(live, l.View())
	}
	o := st.Offers[m.ID]
	httpx.Reply(w, 200, map[string]any{"machine_id": m.ID, "leases": live, "offered": o != nil && o.Available})
}

func (s *Server) consumersList(w http.ResponseWriter, r *http.Request) {
	s.Slots.mu.Lock()
	st := s.Slots.load()
	s.Slots.mu.Unlock()
	out := []map[string]any{}
	for _, c := range st.Consumers {
		n := 0
		for _, l := range st.Live("") {
			if l.Holder.Consumer == c.Name {
				n++
			}
		}
		out = append(out, map[string]any{"name": c.Name, "kinds": c.Kinds, "own_team": c.OwnTeam, "created_by": c.CreatedBy, "leases": n})
	}
	httpx.Reply(w, 200, out)
}

// consumerAdd: an admin adds a consumer. Its key is shown once; only its hash is kept.
func (s *Server) consumerAdd(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	var b struct {
		Name    any `json:"name"`
		Kinds   any `json:"kinds"`
		OwnTeam any `json:"own_team"`
	}
	if err := httpx.ReadJSON(r, httpx.MaxBody, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	name, _ := b.Name.(string)
	if !leases.ConsumerName.MatchString(name) {
		httpx.Error(w, httpx.Fail(400, "name must be lowercase letters, digits and dashes"))
		return
	}
	raw, _ := b.Kinds.([]any)
	kinds := []string{}
	for _, k := range raw {
		if k != "linux" && k != "macos" {
			raw = nil
			break
		}
		if !containsStr(kinds, k.(string)) {
			kinds = append(kinds, k.(string))
		}
	}
	if len(raw) == 0 {
		httpx.Error(w, httpx.Fail(400, "kinds must list linux, macos or both"))
		return
	}
	own := false
	if b.OwnTeam != nil {
		var ok bool
		if own, ok = b.OwnTeam.(bool); !ok {
			httpx.Error(w, httpx.Fail(400, "own_team must be true or false"))
			return
		}
	}
	if containsStr(kinds, "macos") && !own {
		httpx.Error(w, httpx.Fail(400, "only a consumer of the fleet's own team may lease macOS slots"))
		return
	}
	if len(kinds) == 2 {
		kinds = []string{"linux", "macos"}
	}
	key := leases.NewKey()
	if _, err := s.updateSlots(func(st *leases.State, now float64) error {
		if st.Consumer(name) != nil {
			return &leases.Refusal{Code: 409, Msg: name + " already exists"}
		}
		st.Consumers = append(st.Consumers, &leases.Consumer{Name: name, APIKeySHA256: leases.KeyHash(key), Kinds: kinds,
			OwnTeam: own, CreatedBy: by.Name, CreatedAt: now})
		return nil
	}); err != nil {
		slotsError(w, err, nil)
		return
	}
	httpx.Reply(w, 201, map[string]any{"name": name, "kinds": kinds, "own_team": own, "api_key": key})
}

// consumerRemove: an admin removes a consumer, which ends its leases.
func (s *Server) consumerRemove(w http.ResponseWriter, r *http.Request) {
	if s.admin(w, r) == nil {
		return
	}
	name := r.PathValue("name")
	if _, err := s.updateSlots(func(st *leases.State, now float64) error {
		if !st.RemoveConsumer(name, now) {
			return &leases.Refusal{Code: 404, Msg: "no such consumer"}
		}
		return nil
	}); err != nil {
		slotsError(w, err, nil)
		return
	}
	httpx.Reply(w, 200, map[string]string{"removed": name})
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
