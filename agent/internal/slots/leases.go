package slots

import (
	"regexp"
	"sort"
	"sync"
	"time"
)

// State is a lease's state as this Mac reports it. The relay grants (requested) and ends (ended)
// leases; the agent moves them through these.
type State string

const (
	Starting State = "starting"
	Ready    State = "ready"
	Ending   State = "ending"
	// Declined is a lease granted on an offer this Mac no longer makes, which it never took up. The
	// relay ends it with Why.
	Declined State = "declined"
)

type Size struct {
	CPUs      int `json:"cpus"`
	MemoryGiB int `json:"memory_gib"`
	DiskGiB   int `json:"disk_gib"`
}

// Holder is who leased a slot: a consumer of the relay, and the label it gave the lease.
type Holder struct {
	Consumer string `json:"consumer"`
	Label    string `json:"label"`
}

// Lease is one live lease on this Mac, as GET /api/agent/leases lists it.
type Lease struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Size      *Size   `json:"size"`
	Holder    Holder  `json:"holder"`
	GrantedAt float64 `json:"granted_at"` // Unix seconds
	Pubkey    string  `json:"pubkey"`
	SSHPort   int     `json:"ssh_port"`
	State     string  `json:"state"`
	// HostKey is the slot's SSH host key, once the relay saw it ready.
	HostKey string `json:"host_key"`
	// EndsAt is the deadline the relay gave an ending lease, in Unix seconds: its holder's notice
	// runs until then.
	EndsAt *float64 `json:"ends_at"`
}

// Report is one lease in the /status "leases" list. The relay reads id, state and host_key; the
// rest is for Fleet.app's menu.
type Report struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	State     State      `json:"state"`
	Why       string     `json:"why,omitempty"` // why it was declined, or why this Mac ended it
	Size      *Size      `json:"size,omitempty"`
	HostKey   string     `json:"host_key,omitempty"`
	Holder    Holder     `json:"holder"`
	GrantedAt time.Time  `json:"granted_at"`
	EndsAt    *time.Time `json:"ends_at,omitempty"` // the relay's deadline for an ending lease, once it gave one

	pubkey  string // the holder's key, the one key the slot's VM lets in
	sshPort int    // the relay port that leads to the slot's SSH
}

// Spec is what a slot's VM is made from. A macOS slot's Size may be zero, for the default.
type Spec struct {
	ID     string
	Kind   string
	Pubkey string
	Size   Size
}

// Want is a lease held here, as the keeper of the slot VMs reads it.
type Want struct {
	Spec
	State   State
	HostKey string
}

// Carry is a lease whose relay port this Mac carries to its slot's SSH.
type Carry struct {
	ID      string
	Port    int
	HostKey string
}

// The smallest linux slot this Mac runs, the least memory a macOS slot is given, and the slots' relay
// ports, as the relay hands them out.
const (
	MinMemoryGiB      = 2
	MinDiskGiB        = 10
	MinMacOSMemoryGiB = 4
	SlotPortFirst     = 4400
	SlotPortLast      = 4463
)

var ed25519Key = regexp.MustCompile(`^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$`)

var leaseID = regexp.MustCompile(`^[a-f0-9]{16}$`)

// Tracker holds this Mac's leases. The relay's list is the whole truth of which leases exist: one
// it lists that the Mac doesn't hold yet is taken up, and one it no longer lists has ended and is
// dropped. The Mac's own say is only to end a lease when its kind isn't lent: it reports the lease
// ending, and the relay ends it once the notice it showed the holder has run out by its own clock.
type Tracker struct {
	mu     sync.Mutex
	leases map[string]*Report
	// declined are new leases this Mac refused, reported until the relay ends them.
	declined map[string]*Report
	offer    *Offer
	synced   time.Time // when the relay's list was last read
}

func NewTracker() *Tracker {
	return &Tracker{leases: map[string]*Report{}, declined: map[string]*Report{}}
}

// Sync takes up the leases the relay lists and drops the ones it no longer does. A lease the relay
// granted from an older offer is declined unless the offer of now lends its kind with room for it.
func (t *Tracker) Sync(granted []Lease) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.synced = time.Now()
	live := map[string]bool{}
	for _, l := range granted {
		if !leaseID.MatchString(l.ID) {
			continue
		}
		live[l.ID] = true
		r, held := t.leases[l.ID]
		if !held {
			if t.declined[l.ID] != nil {
				continue
			}
			r = &Report{ID: l.ID, Kind: l.Kind, State: Starting, Size: l.Size, Holder: l.Holder,
				GrantedAt: unix(l.GrantedAt)} // the Keeper starts its VM
			if why := t.refusal(l); l.State == "requested" && why != "" {
				r.State, r.Why = Declined, why
				t.declined[l.ID] = r
				continue
			}
			t.leases[l.ID] = r
		}
		// A lease recovered from its VM after a restart learns its details here.
		r.Kind, r.Size, r.Holder, r.GrantedAt = l.Kind, l.Size, l.Holder, unix(l.GrantedAt)
		r.pubkey, r.sshPort = l.Pubkey, l.SSHPort
		if r.HostKey == "" && ed25519Key.MatchString(l.HostKey) {
			r.HostKey = l.HostKey
		}
		if l.State == string(Ending) && l.EndsAt != nil {
			ends := unix(*l.EndsAt)
			r.State, r.EndsAt = Ending, &ends
		}
	}
	for id := range t.leases {
		if !live[id] {
			delete(t.leases, id) // and the Keeper deletes its VM
		}
	}
	for id := range t.declined {
		if !live[id] {
			delete(t.declined, id)
		}
	}
	t.settle()
}

// Synced is when the relay's list was last read, zero before it was.
func (t *Tracker) Synced() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.synced
}

// Lend sets the offer from now on: which kinds are lent, and their caps. A lease of a kind that
// isn't goes ending. A lease already ending stays ending, even if its kind is lent again.
func (t *Tracker) Lend(offer *Offer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.offer = offer
	t.settle()
}

func (t *Tracker) settle() {
	for _, r := range t.leases {
		// A lease recovered from its VM has no kind until the relay's list gives it one.
		if r.State != Ending && r.Kind != "" && !t.offer.Lends(r.Kind) {
			r.State = Ending
		}
	}
}

// refusal is why the offer of now can't take up l beside the leases held, or "" when it can.
func (t *Tracker) refusal(l Lease) string {
	o := t.offer
	if !o.Lends(l.Kind) {
		if why := o.whyNot(l.Kind); why != "" {
			return why
		}
		return "this kind of slot isn't lent"
	}
	n, used := 0, Size{}
	for _, r := range t.leases {
		if r.Kind != l.Kind {
			continue
		}
		n++
		if r.Size != nil {
			used.CPUs, used.MemoryGiB, used.DiskGiB = used.CPUs+r.Size.CPUs, used.MemoryGiB+r.Size.MemoryGiB, used.DiskGiB+r.Size.DiskGiB
		}
	}
	if l.Kind == KindMacOS {
		switch {
		case n >= o.Kinds.MacOS.MaxCount:
			return "no macOS slot is free"
		case l.Size != nil && (l.Size.CPUs < 1 || l.Size.MemoryGiB < MinMacOSMemoryGiB):
			return "a macOS slot here needs at least 1 CPU and 4 GiB of memory"
		case !ed25519Key.MatchString(l.Pubkey):
			return "the lease's key isn't an ed25519 key"
		}
		return ""
	}
	c := o.Kinds.Linux
	if l.Size == nil || n >= c.MaxCount || used.CPUs+l.Size.CPUs > c.MaxCPUs ||
		used.MemoryGiB+l.Size.MemoryGiB > c.MaxMemoryGiB || used.DiskGiB+l.Size.DiskGiB > c.MaxDiskGiB {
		return "no room for this linux slot"
	}
	if l.Size.MemoryGiB < MinMemoryGiB || l.Size.DiskGiB < MinDiskGiB {
		return "a linux slot here needs at least 2 GiB of memory and 10 GiB of disk"
	}
	if !ed25519Key.MatchString(l.Pubkey) {
		return "the lease's key isn't an ed25519 key"
	}
	return ""
}

// Recover holds the leases whose slot VMs exist here, as after the agent restarts, so this Mac
// reports them before the relay's list has been read again and the relay doesn't end them as gone.
// Sync then fills in each one's details, its kind included, or drops it when the relay no longer
// lists it.
func (t *Tracker) Recover(ids []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, id := range ids {
		if _, held := t.leases[id]; held || !leaseID.MatchString(id) {
			continue
		}
		t.leases[id] = &Report{ID: id, State: Starting}
	}
	// No settle: the offer isn't read yet, and settling against none would end every lease.
}

// Wanted is every lease held here: each needs its slot VM.
func (t *Tracker) Wanted() []Want {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Want
	for _, r := range t.leases {
		w := Want{Spec: Spec{ID: r.ID, Kind: r.Kind, Pubkey: r.pubkey}, State: r.State, HostKey: r.HostKey}
		if r.Size != nil {
			w.Size = *r.Size
		}
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Started records a lease's VM up with hostKey: a starting lease goes ready. An ending lease that
// had no key gets none, so a VM that came up after its lease went ending is never reachable. A key
// other than the one the lease had means the VM was made again: the holder pins the old key and its
// disk is gone, so the lease ends.
func (t *Tracker) Started(id, hostKey string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.leases[id]
	switch {
	case r == nil:
	case r.HostKey != "" && r.HostKey != hostKey:
		r.State, r.Why = Ending, "the slot's VM was made again"
	case r.State == Starting:
		r.State, r.HostKey = Ready, hostKey
	}
}

// Fail ends a lease whose VM can't run, with why.
func (t *Tracker) Fail(id, why string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r := t.leases[id]; r != nil && r.State != Ending {
		r.State, r.Why = Ending, why
	}
}

// Carried are the leases whose relay port leads to their slot's SSH now: ready ones, and ending
// ones that were ready, through their notice, as the relay lets their holders in.
func (t *Tracker) Carried() []Carry {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Carry
	for _, r := range t.leases {
		if r.sshPort < SlotPortFirst || r.sshPort > SlotPortLast || r.HostKey == "" {
			continue
		}
		if r.State == Ready || r.State == Ending {
			out = append(out, Carry{ID: r.ID, Port: r.sshPort, HostKey: r.HostKey})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// Holding says whether this Mac holds any lease.
func (t *Tracker) Holding() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.leases) > 0
}

// Reports is the /status "leases" list, declined ones included, never nil: an empty list tells the
// relay this Mac holds none.
func (t *Tracker) Reports() []Report {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Report, 0, len(t.leases)+len(t.declined))
	for _, r := range t.leases {
		out = append(out, *r)
	}
	for _, r := range t.declined {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func unix(sec float64) time.Time { return time.Unix(0, int64(sec*1e9)).UTC() }
