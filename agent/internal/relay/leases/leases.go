// Package leases keeps the relay's slots: what each Mac offers (a Linux VM, a macOS guest), the consumers
// (other services, with an API key) that may lease them, and the leases themselves, as fleet-api.py kept
// them in slots.json.
//
// A lease moves through one state machine: the relay grants it (requested) and ends it (ended); the Mac's
// agent moves it through starting, ready and ending, as agentMoves allows, and nothing else. A Mac declines
// a lease it hasn't taken up, placed on an offer it no longer makes, and the relay ends it with the Mac's
// reason.
package leases

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"sort"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
)

const (
	TTL          = 600.0  // a holder renews within this many seconds, or the lease ends
	Notice       = 300.0  // an ending lease ends this long after the relay saw it go ending: its holder's notice
	OfflineGrace = 90.0   // a Mac unseen this long is offline, and its leases end
	EndedKeep    = 3600.0 // ended leases stay listed this long, so their holders can read why
	StartGrace   = 600.0  // a lease no Mac took up in this many seconds ends

	// Relay ports for leases' SSH, apart from every per-machine range (2222, 3222, 5901, 6081, 7681 + index).
	PortBase  = 4400
	PortCount = 64

	MacOSMaxCount = 2 // Apple's license allows two macOS guests per Mac
)

var (
	Kinds        = []string{"linux", "macos"}
	liveStates   = []string{"requested", "starting", "ready", "ending"}
	agentMoves   = map[string][]string{"requested": {"starting", "ending", "declined"}, "starting": {"ready", "ending"}, "ready": {"ending"}}
	ConsumerName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	APIKey       = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	LeaseID      = regexp.MustCompile(`^[a-f0-9]{16}$`)
)

type bounds struct{ lo, hi int }

var (
	linuxCaps  = []string{"max_cpus", "max_memory_gib", "max_disk_gib", "max_count"}
	capBounds  = map[string]bounds{"max_cpus": {1, 256}, "max_memory_gib": {1, 4096}, "max_disk_gib": {1, 65536}, "max_count": {0, 64}}
	sizeFields = []string{"cpus", "memory_gib", "disk_gib"}
	sizeBounds = map[string]bounds{"cpus": {1, 256}, "memory_gib": {1, 4096}, "disk_gib": {1, 65536}}
	capOf      = map[string]string{"cpus": "max_cpus", "memory_gib": "max_memory_gib", "disk_gib": "max_disk_gib"}
)

// Consumer is a service that may lease slots. Only its key's hash is kept.
type Consumer struct {
	Name         string   `json:"name"`
	APIKeySHA256 string   `json:"api_key_sha256"`
	Kinds        []string `json:"kinds"`
	// OwnTeam marks a consumer of the fleet's own team: only those get macOS slots.
	OwnTeam   bool    `json:"own_team"`
	CreatedBy string  `json:"created_by,omitempty"`
	CreatedAt float64 `json:"created_at,omitempty"`
}

type Holder struct {
	Consumer string `json:"consumer"`
	Label    string `json:"label"`
}

// Lease is one lease. Times are Unix seconds, as fleet-api.py wrote them.
type Lease struct {
	ID          string         `json:"id"`
	MachineID   string         `json:"machine_id"`
	Kind        string         `json:"kind"`
	Size        map[string]int `json:"size"` // cpus, memory_gib, disk_gib; null for a macOS slot of the default size
	Holder      Holder         `json:"holder"`
	Pubkey      string         `json:"pubkey"`
	State       string         `json:"state"`
	SSHPort     int            `json:"ssh_port"`
	HostKey     *string        `json:"host_key"`
	GrantedAt   float64        `json:"granted_at"`
	RenewBy     float64        `json:"renew_by"`
	EndsAt      *float64       `json:"ends_at,omitempty"`
	EndedReason *string        `json:"ended_reason,omitempty"`
	EndedAt     *float64       `json:"ended_at,omitempty"`
}

// View is a lease as consumers and agents see it.
func (l *Lease) View() map[string]any {
	return map[string]any{"id": l.ID, "machine_id": l.MachineID, "kind": l.Kind, "size": l.Size, "holder": l.Holder,
		"pubkey": l.Pubkey, "state": l.State, "ssh_port": l.SSHPort, "host_key": l.HostKey, "granted_at": l.GrantedAt,
		"renew_by": l.RenewBy, "ends_at": l.EndsAt, "ended_reason": l.EndedReason}
}

func (l *Lease) live() bool { return slices.Contains(liveStates, l.State) }

func (l *Lease) end(reason string, now float64) {
	l.State, l.EndedReason, l.EndedAt = "ended", &reason, &now
}

// Lending is whether something is lent now, and if not, why.
type Lending struct {
	Available bool    `json:"available"`
	WhyNot    *string `json:"why_not,omitempty"`
}

// Caps is what a Mac lends of one kind: for Linux, the max_* fields; for macOS, max_count.
type Caps struct {
	Max map[string]int
	Lending
}

func (c Caps) MarshalJSON() ([]byte, error) { return marshalFlat(c.Max, c.Lending) }

func (c *Caps) UnmarshalJSON(b []byte) error {
	var raw map[string]any
	if err := jsonUnmarshal(b, &raw); err != nil {
		return err
	}
	c.Max = map[string]int{}
	for k, v := range raw {
		if f, ok := v.(float64); ok && k != "available" {
			c.Max[k] = int(f)
		}
	}
	c.Available, _ = raw["available"].(bool)
	if w, ok := raw["why_not"].(string); ok {
		c.WhyNot = &w
	}
	return nil
}

// Offer is what a Mac's agent last said it lends.
type Offer struct {
	Kinds map[string]*Caps `json:"kinds"`
	Lending
}

// State is slots.json.
type State struct {
	Consumers []*Consumer        `json:"consumers"`
	Leases    []*Lease           `json:"leases"`
	Offers    map[string]*Offer  `json:"offers"`
	Seen      map[string]float64 `json:"seen"`
	Reported  map[string]float64 `json:"reported"` // when the newest status applied for a Mac was read
	KeysGen   int                `json:"keys_gen"` // kept for fleet-api.py, should the relay move back to it
	Applied   int                `json:"applied_gen"`
}

// Normalize fills what a missing or older file leaves out.
func (s *State) Normalize() {
	if s.Consumers == nil {
		s.Consumers = []*Consumer{}
	}
	if s.Leases == nil {
		s.Leases = []*Lease{}
	}
	if s.Offers == nil {
		s.Offers = map[string]*Offer{}
	}
	if s.Seen == nil {
		s.Seen = map[string]float64{}
	}
	if s.Reported == nil {
		s.Reported = map[string]float64{}
	}
}

// Live is the live leases, of one Mac when mid isn't empty.
func (s *State) Live(mid string) []*Lease {
	var out []*Lease
	for _, l := range s.Leases {
		if l.live() && (mid == "" || l.MachineID == mid) {
			out = append(out, l)
		}
	}
	return out
}

func (s *State) Consumer(name string) *Consumer {
	for _, c := range s.Consumers {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// ByKey is the consumer whose API key is key, or nil. Every stored hash is compared, so the time taken
// doesn't say which consumer came closest.
func (s *State) ByKey(key string) *Consumer {
	if !APIKey.MatchString(key) {
		return nil
	}
	digest := KeyHash(key)
	var found *Consumer
	for _, c := range s.Consumers {
		if subtle.ConstantTimeCompare([]byte(c.APIKeySHA256), []byte(digest)) == 1 {
			found = c
		}
	}
	return found
}

func KeyHash(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}

// NewKey is a consumer's API key: 32 random bytes, base64url, as secrets.token_urlsafe(32) made them.
func NewKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// MayLease says whether c may lease kind. Apple's license lets a Mac run macOS guests for its owner's own
// use, so macOS slots go only to consumers an admin marked as the fleet's own team.
func MayLease(c *Consumer, kind string) bool {
	return slices.Contains(c.Kinds, kind) && (kind != "macos" || c.OwnTeam)
}

// Free is what a Mac's offer of kind still has room for, or nil when it offers no such kind.
func (s *State) Free(mid, kind string) map[string]int {
	o := s.Offers[mid]
	if o == nil || o.Kinds[kind] == nil {
		return nil
	}
	caps := o.Kinds[kind]
	var held []*Lease
	for _, l := range s.Live(mid) {
		if l.Kind == kind {
			held = append(held, l)
		}
	}
	free := map[string]int{"count": caps.Max["max_count"] - len(held)}
	if kind == "macos" {
		return free
	}
	for _, k := range sizeFields {
		used := 0
		for _, l := range held {
			used += l.Size[k]
		}
		free[k] = caps.Max[capOf[k]] - used
	}
	return free
}

// Online says whether a Mac was seen within OfflineGrace.
func (s *State) Online(mid string, now float64) bool { return now-s.Seen[mid] <= OfflineGrace }

// Place is the online Mac that lends kind now with the most room for a lease of it and size, or "". Room
// is compared by free count for macOS, and by free memory, then CPUs, then disk for Linux.
func (s *State) Place(kind string, size map[string]int, active []string, now float64) string {
	ids := slices.Clone(active)
	sort.Strings(ids)
	best, bestRank := "", []int(nil)
	for _, mid := range ids {
		o := s.Offers[mid]
		if o == nil || !o.Available || !s.Online(mid, now) {
			continue
		}
		free := s.Free(mid, kind)
		if free == nil || !o.Kinds[kind].Available || free["count"] < 1 {
			continue
		}
		var rank []int
		if kind == "macos" {
			rank = []int{free["count"]}
		} else {
			if free["cpus"] < size["cpus"] || free["memory_gib"] < size["memory_gib"] || free["disk_gib"] < size["disk_gib"] {
				continue
			}
			rank = []int{free["memory_gib"], free["cpus"], free["disk_gib"]}
		}
		if bestRank == nil || slices.Compare(rank, bestRank) > 0 {
			best, bestRank = mid, rank
		}
	}
	return best
}

func (s *State) freePort() int {
	used := map[int]bool{}
	for _, l := range s.Live("") {
		used[l.SSHPort] = true
	}
	for p := PortBase; p < PortBase+PortCount; p++ {
		if !used[p] {
			return p
		}
	}
	return 0
}

// Refusal is a request the rules turn down, with the HTTP status to answer.
type Refusal struct {
	Code int
	Msg  string
}

func (r *Refusal) Error() string { return r.Msg }

// Grant places a new lease for consumer c, or refuses.
func (s *State) Grant(c *Consumer, kind string, size map[string]int, label, pubkey string, active []string, now float64) (*Lease, error) {
	// One key reaches every port it's listed for, so a key may not serve two consumers.
	for _, l := range s.Live("") {
		if l.Pubkey == pubkey && l.Holder.Consumer != c.Name {
			return nil, &Refusal{409, "this key holds another consumer's lease"}
		}
	}
	mid := s.Place(kind, size, active, now)
	if mid == "" {
		return nil, &Refusal{503, fmt.Sprintf("no Mac has room for this %s slot", kind)}
	}
	port := s.freePort()
	if port == 0 {
		return nil, &Refusal{503, "every slot port on the relay is in use"}
	}
	l := &Lease{ID: newID(), MachineID: mid, Kind: kind, Size: size, Holder: Holder{c.Name, label}, Pubkey: pubkey,
		State: "requested", SSHPort: port, GrantedAt: now, RenewBy: now + TTL}
	s.Leases = append(s.Leases, l)
	return l, nil
}

// ApplyReport takes what a Mac's /status says: its offer, and the states of its leases. A reported state
// is taken only for this Mac's own leases and only along agentMoves. A lease the agent no longer reports
// once it took it up has ended. A status with no leases list (an agent before slots) changes no lease.
func (s *State) ApplyReport(mid string, st map[string]any, now float64) {
	s.Seen[mid] = now
	if o := ParseOffer(st["offer"]); o != nil {
		s.Offers[mid] = o
	} else {
		delete(s.Offers, mid)
	}
	list, ok := st["leases"].([]any)
	if !ok {
		return
	}
	reported := map[string]map[string]any{}
	for _, r := range list {
		if r, ok := r.(map[string]any); ok {
			if id, ok := r["id"].(string); ok {
				reported[id] = r
			}
		}
	}
	for _, l := range s.Live(mid) {
		r := reported[l.ID]
		if r == nil {
			switch l.State {
			case "requested":
			case "ending":
				l.end("ended by the Mac", now)
			default:
				l.end("the Mac stopped running it", now)
			}
			continue
		}
		next, _ := r["state"].(string)
		if next == l.State || !slices.Contains(agentMoves[l.State], next) {
			continue
		}
		switch next {
		case "ready":
			hk, _ := r["host_key"].(string)
			if !machines.Ed25519.MatchString(hk) {
				continue
			}
			l.HostKey = &hk
		case "declined":
			if why, _ := r["why"].(string); machines.PlainText(why) {
				l.end("declined by the Mac: "+why, now)
			} else {
				l.end("declined by the Mac", now)
			}
			continue
		case "ending":
			ends := now + Notice
			l.EndsAt = &ends
			l.RenewBy = max(l.RenewBy, ends) // renewals are refused while ending
		}
		l.State = next
	}
}

// MacOffline ends the leases of a Mac unseen for OfflineGrace.
func (s *State) MacOffline(mid string, now float64) {
	if s.Online(mid, now) {
		return
	}
	for _, l := range s.Live(mid) {
		l.end("the Mac went offline", now)
	}
}

// Sweep ends leases whose holder didn't renew them, whose Mac left the fleet or whose consumer may no
// longer hold their kind, and forgets ended ones after EndedKeep. It needs no Mac's status.
func (s *State) Sweep(active []string, now float64) {
	for _, l := range s.Live("") {
		holder := s.Consumer(l.Holder.Consumer)
		switch {
		case !slices.Contains(active, l.MachineID):
			l.end("the Mac left the fleet", now)
		case holder != nil && !MayLease(holder, l.Kind):
			l.end("its consumer may not hold this kind of slot", now)
		case now > l.RenewBy:
			l.end("not renewed in time", now)
		case l.State == "requested" && now-l.GrantedAt > StartGrace:
			l.end("the Mac never started it", now)
		case l.State == "ending" && l.EndsAt != nil && now >= *l.EndsAt:
			l.end("ended by the Mac after its notice", now)
		}
	}
	s.Leases = slices.DeleteFunc(s.Leases, func(l *Lease) bool {
		return l.State == "ended" && (l.EndedAt == nil || now-*l.EndedAt >= EndedKeep)
	})
}

// Renew or release one of c's own leases. Another consumer's lease is not found.
func (s *State) Change(c *Consumer, id string, renew bool, now float64) (*Lease, error) {
	var l *Lease
	for _, x := range s.Leases {
		if x.ID == id && x.Holder.Consumer == c.Name {
			l = x
		}
	}
	if l == nil {
		return nil, &Refusal{404, "no such lease"}
	}
	if l.State == "ended" {
		if renew {
			return l, &Refusal{409, "this lease has ended"}
		}
		return l, nil
	}
	if renew && l.State == "ending" {
		return l, &Refusal{409, "the Mac is ending this lease at ends_at"}
	}
	if renew {
		l.RenewBy = now + TTL
	} else {
		l.end("released by its holder", now)
	}
	return l, nil
}

// RemoveConsumer removes a consumer and ends its leases.
func (s *State) RemoveConsumer(name string, now float64) bool {
	if s.Consumer(name) == nil {
		return false
	}
	s.Consumers = slices.DeleteFunc(s.Consumers, func(c *Consumer) bool { return c.Name == name })
	for _, l := range s.Live("") {
		if l.Holder.Consumer == name {
			l.end("its consumer was removed", now)
		}
	}
	return true
}

// Reach is a lease whose holder may reach its slot now.
type Reach struct {
	Lease     string
	MachineID string
	Port      int
	Key       string // the holder's key, bare
	Consumer  string
}

// Reachable is the leases whose holders may reach their slots now, by port: each ready lease, and an
// ending one that was ready, through its notice. Leases past renew_by, on a Mac that isn't active, or
// outside the port range are left out, as is a key or a port that two consumers would share.
func (s *State) Reachable(active []string, now float64) map[int]Reach {
	var found []Reach
	consumersOfKey, keysOfPort := map[string]map[string]bool{}, map[int]map[string]bool{}
	for _, l := range s.Leases {
		if !slices.Contains(active, l.MachineID) {
			continue
		}
		if !(l.State == "ready" || (l.State == "ending" && l.HostKey != nil)) {
			continue
		}
		if l.SSHPort < PortBase || l.SSHPort >= PortBase+PortCount || l.RenewBy < now ||
			!machines.Ed25519.MatchString(l.Pubkey) || !ConsumerName.MatchString(l.Holder.Consumer) {
			continue
		}
		found = append(found, Reach{l.ID, l.MachineID, l.SSHPort, l.Pubkey, l.Holder.Consumer})
		if consumersOfKey[l.Pubkey] == nil {
			consumersOfKey[l.Pubkey] = map[string]bool{}
		}
		consumersOfKey[l.Pubkey][l.Holder.Consumer] = true
		if keysOfPort[l.SSHPort] == nil {
			keysOfPort[l.SSHPort] = map[string]bool{}
		}
		keysOfPort[l.SSHPort][l.Pubkey] = true
	}
	out := map[int]Reach{}
	for _, r := range found {
		if len(keysOfPort[r.Port]) == 1 && len(consumersOfKey[r.Key]) == 1 {
			out[r.Port] = r
		}
	}
	return out
}

// ---- parsing what agents and consumers send ----

func boundedInt(v any, b bounds) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) || int(f) < b.lo || int(f) > b.hi {
		return 0, false
	}
	return int(f), true
}

// parseLending reads v's available and why_not; false when either is malformed. A kind from an agent
// before per-kind rules has no available of its own and takes the offer's (inherit).
func parseLending(v map[string]any, inherit *bool) (Lending, bool) {
	var out Lending
	a, ok := v["available"].(bool)
	if _, present := v["available"]; !present && inherit != nil {
		a, ok = *inherit, true
	}
	if !ok {
		return out, false
	}
	out.Available = a
	if w, present := v["why_not"]; present && w != nil {
		s, ok := w.(string)
		if !ok || !machines.PlainText(s) {
			return out, false
		}
		out.WhyNot = &s
	}
	return out, true
}

// ParseOffer is a Mac's offer from its /status, or nil when it offers nothing or the offer is malformed.
func ParseOffer(v any) *Offer {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	kinds, ok := m["kinds"].(map[string]any)
	if !ok || len(kinds) == 0 {
		return nil
	}
	lending, ok := parseLending(m, nil)
	if !ok {
		return nil
	}
	o := &Offer{Kinds: map[string]*Caps{}, Lending: lending}
	for k, raw := range kinds {
		kv, ok := raw.(map[string]any)
		if !ok || !slices.Contains(Kinds, k) {
			return nil
		}
		caps := &Caps{Max: map[string]int{}}
		fields := linuxCaps
		if k == "macos" {
			fields = []string{"max_count"}
		}
		for _, f := range fields {
			b := capBounds[f]
			if k == "macos" {
				b = bounds{0, MacOSMaxCount}
			}
			n, ok := boundedInt(kv[f], b)
			if !ok {
				return nil
			}
			caps.Max[f] = n
		}
		if caps.Lending, ok = parseLending(kv, &o.Available); !ok {
			return nil
		}
		o.Kinds[k] = caps
	}
	return o
}

// ParseSize is a lease's size: exactly cpus, memory_gib and disk_gib, whole numbers in bounds.
func ParseSize(v any) map[string]int {
	m, ok := v.(map[string]any)
	if !ok || len(m) != len(sizeFields) {
		return nil
	}
	out := map[string]int{}
	for _, k := range sizeFields {
		n, ok := boundedInt(m[k], sizeBounds[k])
		if !ok {
			return nil
		}
		out[k] = n
	}
	return out
}
