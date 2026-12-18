package slots

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offers"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
)

const maxReply = 256 << 10

// Listing is what the relay says of this Mac: its live leases, and whether the relay would place
// another one here.
type Listing struct {
	Leases  []Lease `json:"leases"`
	Offered bool    `json:"offered"`
}

// Fetch reads this Mac's listing from the relay, with its agent key.
func Fetch(ctx context.Context, client *http.Client, dashboard, agentKey string) (Listing, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(dashboard, "/")+"/api/agent/leases", nil)
	if err != nil {
		return Listing{}, err
	}
	req.Header.Set(term.AgentKeyHeader, agentKey)
	res, err := client.Do(req)
	if err != nil {
		return Listing{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Listing{}, fmt.Errorf("relay answered %s", res.Status)
	}
	var body Listing
	if err := json.NewDecoder(io.LimitReader(res.Body, maxReply)).Decode(&body); err != nil {
		return Listing{}, err
	}
	if body.Leases == nil {
		return Listing{}, fmt.Errorf("relay sent no lease list")
	}
	return body, nil
}

// Loop keeps the offer and the leases current. Each Tick reads the owner's settings and the Mac's
// facts again, so a change in Fleet.app or a pulled power cord counts within one tick.
type Loop struct {
	// Owner reads the owner's offer settings and whether slots are paused.
	Owner  func() (*config.Offer, bool, error)
	Facts  func() offers.Facts
	Fetch  func(context.Context) (Listing, error)
	Leases *Tracker
	Now    func() time.Time
	// Guard, when set, says why slots can't be lent safely now, or nil: while it does, no kind is
	// lent, so a new lease is declined with its reason and a held one ends with notice.
	Guard func(context.Context) error

	mu        sync.Mutex
	offer     *Offer
	drainedAt *time.Time
	badOwner  string
	unguarded string
	failing   bool
}

// Offer is the offer as of the last Tick, nil when the owner offers nothing.
func (l *Loop) Offer() *Offer {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.offer
}

// DrainedAt is when, with slots paused, the relay first listed no lease on this Mac and no offer,
// so it had seen every lease end and would place no other; nil while that isn't so.
func (l *Loop) DrainedAt() *time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.drainedAt
}

// Tick evaluates the owner's rules, ends the leases of kinds no longer lent, then reads the relay's
// leases while there is an offer, a lease to report or a pause to drain. Settings that can't be read or don't parse
// offer nothing, so their leases end with notice. A failed relay read changes no lease, so a relay
// that is briefly away ends none.
func (l *Loop) Tick(ctx context.Context) {
	f := l.Facts()
	c, paused, err := l.Owner()
	var owner *Owner
	if err == nil {
		owner, err = ParseOffer(c)
	}
	l.mu.Lock()
	if err != nil && err.Error() != l.badOwner {
		log.Printf("slots: the owner's offer settings: %v", err)
	}
	l.badOwner = ""
	if err != nil {
		l.badOwner = err.Error()
	}
	offer := owner.Offer(f, paused)
	l.mu.Unlock()
	var unguarded string
	if (offer.Lends(KindLinux) || offer.Lends(KindMacOS)) && l.Guard != nil {
		if err := l.Guard(ctx); err != nil {
			unguarded = "the slot network wall isn't in force: " + err.Error()
			offer.withhold(KindLinux, unguarded)
			offer.withhold(KindMacOS, unguarded)
		}
	}
	l.mu.Lock()
	if unguarded != "" && unguarded != l.unguarded {
		log.Printf("slots: lending no slot: %s", unguarded)
	}
	l.unguarded = unguarded
	l.offer = offer
	l.mu.Unlock()
	l.Leases.Lend(offer)

	if offer == nil && len(l.Leases.Reports()) == 0 && !paused {
		l.setDrained(nil)
		return
	}
	listing, err := l.Fetch(ctx)
	switch {
	case err == nil:
		l.Leases.Sync(listing.Leases)
		l.failing = false
		if !paused || len(listing.Leases) > 0 || listing.Offered || len(l.Leases.Reports()) > 0 {
			l.setDrained(nil)
		} else if l.DrainedAt() == nil {
			at := l.Now() // after the fetch, so after the pause this tick read
			l.setDrained(&at)
		}
	case !l.failing && ctx.Err() == nil:
		log.Printf("slots: reading leases: %v", err)
		l.failing = true
	}
}

func (l *Loop) setDrained(at *time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drainedAt = at
}

// Run ticks now and every `every` until ctx ends.
func (l *Loop) Run(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		l.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
