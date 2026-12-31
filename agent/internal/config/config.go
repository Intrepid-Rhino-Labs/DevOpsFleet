// Package config holds the agent's identity in the fleet, written once the Mac is approved.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type Relay struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	HostKey string `json:"host_key"`
}

// Ports on the relay this Mac forwards; a port the mode doesn't use is 0.
type Ports struct {
	SSH   int `json:"ssh,omitempty"`
	Web   int `json:"web"`
	VNC   int `json:"vnc,omitempty"`
	VMSSH int `json:"vmssh,omitempty"`
}

// Modes: native (terminal and screen sharing), container (a Linux VM runs agents' containers, no
// Mac shell or screen), both, or terminals (Fleet Terminal's own terminals and nothing else).
const (
	ModeNative    = "native"
	ModeContainer = "container"
	ModeBoth      = "both"
	ModeTerminals = "terminals"
)

// Compute is set in container modes: the agents server's key, for the VM's authorized_keys, and
// the relay port where the agents API is published.
type Compute struct {
	AgentsPubkey string `json:"agents_pubkey"`
	APIPort      int    `json:"api_port"`
	// The VM's size, chosen by the Mac's owner; zero means the default.
	CPUs      int `json:"cpus,omitempty"`
	MemoryGiB int `json:"memory_gib,omitempty"`
	DiskGiB   int `json:"disk_gib,omitempty"`
}

// Offer is what this Mac lends as slots, per kind, set by its owner. A kind left out isn't offered.
type Offer struct {
	Linux *LinuxOffer `json:"linux,omitempty"`
	MacOS *MacOSOffer `json:"macos,omitempty"`
}

// LinuxCaps caps the Linux slots leased on this Mac at once: their CPUs, memory and disk together,
// and their number.
type LinuxCaps struct {
	MaxCPUs      int `json:"max_cpus"`
	MaxMemoryGiB int `json:"max_memory_gib"`
	MaxDiskGiB   int `json:"max_disk_gib"`
	MaxCount     int `json:"max_count"`
}

// MacOSCaps: at most MaxCount macOS slots at once, each a macOS guest VM.
type MacOSCaps struct {
	MaxCount int `json:"max_count"`
}

type LinuxOffer struct {
	LinuxCaps
	Rules Rules `json:"rules"`
}

type MacOSOffer struct {
	MacOSCaps
	Rules Rules `json:"rules"`
}

// Rules are when the owner lends a kind. Each rule left at its zero value doesn't apply, so a kind
// with no rules is lent whenever the agent runs.
type Rules struct {
	// OnPower: only while the Mac runs on AC power.
	OnPower bool `json:"on_power"`
	// Hours: only inside one of these windows, in the Mac's local time. None means any time.
	Hours []Hours `json:"hours,omitempty"`
	// WhenIdleMin: only once nobody has used the keyboard or mouse for this many minutes.
	WhenIdleMin int `json:"when_idle_min,omitempty"`
}

// Hours is a window from From to To ("HH:MM") on each of Days ("mon" to "sun"). A window whose To
// is before its From runs past midnight into the next day.
type Hours struct {
	Days []string `json:"days"`
	From string   `json:"from"`
	To   string   `json:"to"`
}

type Config struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Relay     Relay  `json:"relay"`
	Ports     Ports  `json:"ports"`
	Dashboard string `json:"dashboard"`
	// AgentKey arrives with the approval. The relay's Caddy and fleet-api send it with every request
	// to this Mac's web port, and the agent refuses requests without it.
	AgentKey string   `json:"agent_key"`
	Mode     string   `json:"mode,omitempty"`
	Compute  *Compute `json:"compute,omitempty"`
	// Offer is nil when this Mac offers no slots.
	Offer *Offer `json:"offer,omitempty"`
}

// HasScreen: the Mac's own SSH, terminals and Screen Sharing are offered.
func (c *Config) HasScreen() bool { return c.Mode == ModeNative || c.Mode == ModeBoth }

// OnlyTerminals: Fleet Terminal is all of this Mac that the relay reaches.
func (c *Config) OnlyTerminals() bool { return c.Mode == ModeTerminals }

// HasVM: the Mac runs a VM for agents' containers.
func (c *Config) HasVM() bool { return c.Mode == ModeContainer || c.Mode == ModeBoth }

// Dir is where the agent keeps its key, config and state: $FLEET_HOME, or
// ~/Library/Application Support/Fleet.
func Dir() string {
	if d := os.Getenv("FLEET_HOME"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Application Support", "Fleet")
}

func KeyPath(dir string) string    { return filepath.Join(dir, "tunnel_ed25519") }
func configPath(dir string) string { return filepath.Join(dir, "config.json") }

var ErrNotEnrolled = errors.New("not enrolled: run the Fleet app to join a fleet")

func Load(dir string) (*Config, error) {
	b, err := os.ReadFile(configPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.ID == "" || c.Relay.Host == "" || c.Relay.HostKey == "" || c.Ports.Web == 0 {
		return nil, errors.New("config is incomplete")
	}
	if c.Mode == "" {
		c.Mode = ModeNative // configs from before modes
	}
	switch {
	case c.Mode != ModeNative && c.Mode != ModeContainer && c.Mode != ModeBoth && c.Mode != ModeTerminals:
		return nil, fmt.Errorf("unknown mode %q", c.Mode)
	case c.HasVM() && (c.Ports.VMSSH == 0 || c.Compute == nil || c.Compute.APIPort == 0):
		return nil, errors.New("container mode config is incomplete: leave the fleet and join again")
	case c.HasScreen() && (c.Ports.SSH == 0 || c.Ports.VNC == 0):
		return nil, errors.New("config is incomplete")
	}
	// The relay names the ports. One it adds here would open this Mac's SSH or screen to it.
	if c.OnlyTerminals() && (c.Ports.SSH != 0 || c.Ports.VNC != 0 || c.Ports.VMSSH != 0 || c.Compute != nil) {
		return nil, errors.New("the relay asked for more of this Mac than its terminals")
	}
	if c.AgentKey == "" {
		return nil, errors.New("config has no agent key (this Mac joined before the relay issued them): leave the fleet and join again")
	}
	return &c, nil
}

func Save(dir string, c *Config) error {
	return WriteFileAtomic(configPath(dir), c, 0o600)
}

// WriteFileAtomic writes JSON to path via a temp file of its own and rename, so writers at once
// each land whole and the last rename wins.
func WriteFileAtomic(path string, v any, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // after the rename there is nothing left to remove
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
