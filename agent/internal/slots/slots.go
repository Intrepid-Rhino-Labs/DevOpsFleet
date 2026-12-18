// Package slots reports the slots this Mac offers, lent by its owner's rules, keeps the leases the
// relay grants on them, and keeps a VM for each lease (Keeper): a Linux VM, or a macOS guest.
package slots

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offers"
)

// MacOSMaxCount is Apple's license limit on macOS guests per Mac.
const MacOSMaxCount = 2

// appleSilicon is whether this Mac can run macOS guests: Virtualization.framework runs them only on
// Apple silicon, so an Intel Mac lends Linux slots only.
var appleSilicon = runtime.GOARCH == "arm64"

const (
	KindLinux = "linux"
	KindMacOS = "macos"
)

// Lending is whether a kind is lent now, and if not, why.
type Lending struct {
	Available bool   `json:"available"`
	WhyNot    string `json:"why_not,omitempty"`
}

type LinuxKind struct {
	config.LinuxCaps
	Lending
}

type MacOSKind struct {
	config.MacOSCaps
	Lending
}

type Kinds struct {
	Linux *LinuxKind `json:"linux,omitempty"`
	MacOS *MacOSKind `json:"macos,omitempty"`
}

// Offer is the /status "offer": what this Mac lends, per kind and as a whole. It is available when
// some kind is, and the relay places a lease only on a kind that is.
type Offer struct {
	Kinds Kinds `json:"kinds"`
	Lending
}

// Lends says whether the offer lends kind now.
func (o *Offer) Lends(kind string) bool {
	switch {
	case o == nil:
		return false
	case kind == KindLinux:
		return o.Kinds.Linux != nil && o.Kinds.Linux.Available
	case kind == KindMacOS:
		return o.Kinds.MacOS != nil && o.Kinds.MacOS.Available
	}
	return false
}

// withhold stops the offer lending kind, for why.
func (o *Offer) withhold(kind, why string) {
	if kind == KindLinux && o.Kinds.Linux != nil {
		o.Kinds.Linux.Lending = Lending{WhyNot: why}
	}
	if kind == KindMacOS && o.Kinds.MacOS != nil {
		o.Kinds.MacOS.Lending = Lending{WhyNot: why}
	}
	if o.Available = o.Lends(KindLinux) || o.Lends(KindMacOS); !o.Available {
		o.WhyNot = why
	}
}

// whyNot is why the offer doesn't lend kind, when it says.
func (o *Offer) whyNot(kind string) string {
	switch {
	case o == nil:
		return "this Mac offers no slots now"
	case kind == KindLinux && o.Kinds.Linux != nil:
		return o.Kinds.Linux.WhyNot
	case kind == KindMacOS && o.Kinds.MacOS != nil:
		return o.Kinds.MacOS.WhyNot
	}
	return ""
}

// Owner is an owner's offer settings, checked: the caps and parsed rules of each kind offered.
type Owner struct {
	linux      *config.LinuxCaps
	linuxRules offers.Rules
	macos      *config.MacOSCaps
	macosRules offers.Rules
}

// ParseOffer checks an owner's offer settings strictly. Settings that offer no kind are nil, nil.
func ParseOffer(c *config.Offer) (*Owner, error) {
	if c == nil || (c.Linux == nil && c.MacOS == nil) {
		return nil, nil
	}
	o := &Owner{}
	var err error
	if l := c.Linux; l != nil {
		if l.MaxCPUs < 1 || l.MaxMemoryGiB < 1 || l.MaxDiskGiB < 1 || l.MaxCount < 0 {
			return nil, errors.New("linux: max_cpus, max_memory_gib and max_disk_gib must be at least 1, max_count at least 0")
		}
		if o.linuxRules, err = offers.ParseRules(l.Rules); err != nil {
			return nil, fmt.Errorf("linux rules: %w", err)
		}
		o.linux = &l.LinuxCaps
	}
	if m := c.MacOS; m != nil {
		if m.MaxCount < 0 || m.MaxCount > MacOSMaxCount {
			return nil, fmt.Errorf("macos: max_count must be 0 to %d", MacOSMaxCount)
		}
		if o.macosRules, err = offers.ParseRules(m.Rules); err != nil {
			return nil, fmt.Errorf("macos rules: %w", err)
		}
		o.macos = &m.MacOSCaps
	}
	return o, nil
}

const whyPaused = "paused by the owner"

func lending(r offers.Rules, f offers.Facts, paused bool) Lending {
	if paused {
		return Lending{WhyNot: whyPaused}
	}
	ok, why := r.Check(f)
	return Lending{Available: ok, WhyNot: why}
}

// Offer is what the owner lends given the facts; paused lends nothing. A nil Owner offers nothing,
// and an Intel Mac offers no macOS slots whatever its settings say.
func (o *Owner) Offer(f offers.Facts, paused bool) *Offer {
	if o == nil || (o.linux == nil && !appleSilicon) {
		return nil
	}
	out := &Offer{}
	var whys []string
	if o.linux != nil {
		out.Kinds.Linux = &LinuxKind{*o.linux, lending(o.linuxRules, f, paused)}
		whys = append(whys, out.Kinds.Linux.WhyNot)
	}
	if o.macos != nil && appleSilicon {
		out.Kinds.MacOS = &MacOSKind{*o.macos, lending(o.macosRules, f, paused)}
		whys = append(whys, out.Kinds.MacOS.WhyNot)
	}
	out.Available = out.Lends(KindLinux) || out.Lends(KindMacOS)
	if !out.Available {
		out.WhyNot = whys[0]
	}
	return out
}

// PausedPath is the file whose presence pauses every slot: Fleet.app's Pause writes it.
func PausedPath(dir string) string { return filepath.Join(dir, "slots-paused") }

func SetPaused(dir string, paused bool) error {
	if !paused {
		if err := os.Remove(PausedPath(dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(PausedPath(dir), nil, 0o600)
}

func Paused(dir string) bool {
	_, err := os.Stat(PausedPath(dir))
	return err == nil
}

// Drain is a pause as Fleet.app waits on it: drained once the relay has seen every lease end since
// the pause began, so the agent can stop without the relay ending any lease as gone offline.
type Drain struct {
	Paused  bool `json:"paused"`
	Drained bool `json:"drained"`
}

// DrainOf reads the pause and judges drainedAt, the running agent's Loop.DrainedAt as it last saved
// it, against when the pause began. Pausing again starts the wait again.
func DrainOf(dir string, drainedAt *time.Time) Drain {
	fi, err := os.Stat(PausedPath(dir))
	if err != nil {
		return Drain{}
	}
	return Drain{Paused: true, Drained: drainedAt != nil && drainedAt.After(fi.ModTime())}
}

// ReadOffer reads an owner's offer settings as Fleet.app writes them, strictly: unknown fields,
// trailing data and settings ParseOffer refuses are errors. Settings that offer no kind are nil.
func ReadOffer(r io.Reader) (*config.Offer, error) {
	dec := json.NewDecoder(io.LimitReader(r, 64<<10))
	dec.DisallowUnknownFields()
	var c config.Offer
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("offer settings: %w", err)
	}
	if dec.More() {
		return nil, errors.New("offer settings: more than one JSON value")
	}
	owner, err := ParseOffer(&c)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, nil
	}
	return &c, nil
}
