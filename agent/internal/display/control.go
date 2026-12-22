// Package display switches this Mac's display mode for screen sharing (fewer pixels is the only way
// to make macOS Screen Sharing send less) and puts it back. Same behaviour as fleet-web.py.
package display

import (
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"
)

// IdleRestore: with no screen share connected for this long, the original mode comes back.
const IdleRestore = 60 * time.Second

type Desc struct{ W, H, PW, PH int }

func (d Desc) ID() string { return fmt.Sprintf("%dx%d@%dx%d", d.PW, d.PH, d.W, d.H) }

type Mode struct {
	Handle any
	Desc   Desc
}

// Backend is CoreGraphics on macOS, a fake in tests. Apply must be "for this process only", so
// macOS restores the original mode if the agent exits.
type Backend interface {
	Modes() ([]Mode, error)
	Current() (Desc, error)
	Apply(Mode) error
}

// Lister is a Backend that can also say where each active display is. The screen share uses it to zoom
// to one display of several.
type Lister interface {
	Displays() ([]Screen, error)
}

// Screen is one active display: its place and size in points, in the coordinates macOS lays all displays
// out in (the main display's top left is 0,0), and its size in pixels.
type Screen struct {
	ID          uint32 `json:"id"`
	X           int    `json:"x"`
	Y           int    `json:"y"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	PixelWidth  int    `json:"pixel_width"`
	PixelHeight int    `json:"pixel_height"`
	Main        bool   `json:"main"`
}

type ModeInfo struct {
	ID          string `json:"id"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	PixelWidth  int    `json:"pixel_width"`
	PixelHeight int    `json:"pixel_height"`
	Retina      bool   `json:"retina"`
}

type State struct {
	Current  string     `json:"current"`
	Original string     `json:"original"`
	Changed  bool       `json:"changed"`
	Modes    []ModeInfo `json:"modes"`
	Displays []Screen   `json:"displays,omitempty"` // left out when the backend can't list them
}

var ErrNoSuchMode = errors.New("no such mode")

type Control struct {
	mu        sync.Mutex
	newBack   func() (Backend, error)
	back      Backend
	original  *Desc
	idleSince time.Time
}

func NewControl(newBackend func() (Backend, error)) *Control { return &Control{newBack: newBackend} }

func (c *Control) backend() (Backend, error) {
	if c.back == nil {
		b, err := c.newBack()
		if err != nil {
			return nil, err
		}
		c.back = b
	}
	return c.back, nil
}

func (c *Control) modes() ([]Mode, error) {
	b, err := c.backend()
	if err != nil {
		return nil, err
	}
	all, err := b.Modes()
	if err != nil {
		return nil, err
	}
	seen := map[Desc]bool{}
	var out []Mode
	for _, m := range all {
		if !seen[m.Desc] {
			seen[m.Desc] = true
			out = append(out, m)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Desc, out[j].Desc
		if a.PW*a.PH != b.PW*b.PH {
			return a.PW*a.PH > b.PW*b.PH
		}
		return a.PW > b.PW
	})
	return out, nil
}

func (c *Control) state() (*State, error) {
	b, err := c.backend()
	if err != nil {
		return nil, err
	}
	cur, err := b.Current()
	if err != nil {
		return nil, err
	}
	ms, err := c.modes()
	if err != nil {
		return nil, err
	}
	orig := cur
	if c.original != nil {
		orig = *c.original
	}
	st := &State{Current: cur.ID(), Original: orig.ID(), Changed: c.original != nil && *c.original != cur, Modes: []ModeInfo{}}
	for _, m := range ms {
		d := m.Desc
		st.Modes = append(st.Modes, ModeInfo{ID: d.ID(), Width: d.W, Height: d.H, PixelWidth: d.PW, PixelHeight: d.PH, Retina: d.PW > d.W})
	}
	if l, ok := b.(Lister); ok {
		if ds, err := l.Displays(); err == nil {
			st.Displays = ds
		}
	}
	return st, nil
}

func (c *Control) State() (*State, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state()
}

// Switch to a mode id, or "original" to restore.
func (c *Control) Switch(id string) (*State, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == "original" {
		return c.restore()
	}
	ms, err := c.modes()
	if err != nil {
		return nil, err
	}
	var target *Mode
	for i := range ms {
		if ms[i].Desc.ID() == id {
			target = &ms[i]
			break
		}
	}
	if target == nil {
		return nil, ErrNoSuchMode
	}
	b, _ := c.backend()
	cur, err := b.Current()
	if err != nil {
		return nil, err
	}
	if c.original == nil {
		o := cur
		c.original = &o
	}
	if cur != target.Desc {
		if err := b.Apply(*target); err != nil {
			return nil, err
		}
	}
	c.idleSince = time.Time{}
	if now, err := b.Current(); err == nil && c.original != nil && now == *c.original {
		c.original = nil
	}
	return c.state()
}

func (c *Control) restore() (*State, error) {
	if c.original != nil {
		ms, err := c.modes()
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if m.Desc == *c.original {
				b, _ := c.backend()
				if err := b.Apply(m); err != nil {
					return nil, err
				}
				break
			}
		}
		log.Printf("display restored to %s", c.original.ID())
		c.original = nil
	}
	c.idleSince = time.Time{}
	return c.state()
}

func (c *Control) Changed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.original != nil
}

// IdleCheck is called every few seconds: it restores once no screen share has been connected for
// IdleRestore. Returns true when it restored.
func (c *Control) IdleCheck(shareActive bool, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.original == nil || shareActive {
		c.idleSince = time.Time{}
		return false
	}
	if c.idleSince.IsZero() {
		c.idleSince = now
		return false
	}
	if now.Sub(c.idleSince) >= IdleRestore {
		_, _ = c.restore()
		return true
	}
	return false
}
