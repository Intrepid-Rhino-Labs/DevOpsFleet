// Package adminaccess keeps the addresses allowed to reach the relay host's own SSH (its admin login), and
// turns them into an nftables table.
//
// Two lists, merged: the host's, which only root writes (/etc/fleet-relay/firewall.json: the port, and
// addresses set at install), and the relay's (admin-access.json in its data folder), which admins change
// from the web app with a passkey. The relay never touches the firewall: a root unit applies the lists
// whenever either changes, and only after checking every entry, since the relay's file is written by an
// internet-facing process.
package adminaccess

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

const (
	// HostConfig is root's: the port, and the install's own entries.
	HostConfig = "/etc/fleet-relay/firewall.json"
	// FileName is the relay's list, in its data folder.
	FileName = "admin-access.json"
	// Table is the nftables table this owns; nothing else is touched.
	Table = "fleet_admin"

	maxEntries = 64
	maxFile    = 64 * 1024
	maxLabel   = 60
)

// Entry is one allowed address.
type Entry struct {
	IP      string     `json:"ip"`
	Label   string     `json:"label,omitempty"`
	By      string     `json:"by,omitempty"` // who allowed it: a person's name, or "install"
	At      time.Time  `json:"at"`
	Expires *time.Time `json:"expires,omitempty"` // nil: until removed
}

// Host is root's settings file.
type Host struct {
	Port    int     `json:"port"`
	Entries []Entry `json:"entries"`
}

type list struct {
	Entries []Entry `json:"entries"`
}

// Durations are the choices the web app offers; 0 is "always".
var Durations = map[string]time.Duration{"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "always": 0}

// ParseIP accepts one address, IPv4 or IPv6, that could be someone's: no ranges, nothing local or special.
func ParseIP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q isn't an IP address", s)
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || (a.Is4() && a == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
		return netip.Addr{}, fmt.Errorf("%s can't be allowed: it isn't a public address", a)
	}
	return a, nil
}

// CleanLabel keeps a label to one short line of printable text.
func CleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > maxLabel {
		s = string(r[:maxLabel])
	}
	return s
}

// Live is the entries still in force at now, with valid addresses, one per address: of two for the same
// address, the one that lasts longer, so a timed approval never cuts short one that has no end.
func Live(entries []Entry, now time.Time) []Entry {
	seen := map[netip.Addr]int{}
	var out []Entry
	for _, e := range entries {
		a, err := ParseIP(e.IP)
		if err != nil || (e.Expires != nil && !e.Expires.After(now)) {
			continue
		}
		e.IP = a.String()
		if i, ok := seen[a]; ok {
			if old := out[i]; old.Expires != nil && (e.Expires == nil || e.Expires.After(*old.Expires)) {
				out[i] = e
			}
			continue
		}
		seen[a] = len(out)
		out = append(out, e)
	}
	return out
}

// Script is the nftables script for port and entries at now: the table replaced whole, in one transaction.
// A timed entry gets an element timeout, so it lapses in the kernel even if nothing runs at its expiry.
// Connections already open stay up; loopback is always let in.
func Script(port int, entries []Entry, now time.Time) (string, error) {
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("port %d", port)
	}
	var v4, v6 []string
	for _, e := range Live(entries, now) {
		el := e.IP
		if e.Expires != nil {
			el += fmt.Sprintf(" timeout %ds", int(e.Expires.Sub(now).Seconds())+1)
		}
		if a, _ := netip.ParseAddr(e.IP); a.Is4() {
			v4 = append(v4, el)
		} else {
			v6 = append(v6, el)
		}
	}
	set := func(name, typ string, els []string) string {
		s := fmt.Sprintf("\tset %s {\n\t\ttype %s\n\t\tflags timeout\n", name, typ)
		if len(els) > 0 {
			s += "\t\telements = { " + strings.Join(els, ", ") + " }\n"
		}
		return s + "\t}\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n", Table, Table, Table)
	b.WriteString(set("allow4", "ipv4_addr", v4))
	b.WriteString(set("allow6", "ipv6_addr", v6))
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n"+
		"\t\ttcp dport %[1]d ct state established,related accept\n"+
		"\t\ttcp dport %[1]d iifname \"lo\" accept\n"+
		"\t\ttcp dport %[1]d ip saddr @allow4 accept\n"+
		"\t\ttcp dport %[1]d ip6 saddr @allow6 accept\n"+
		"\t\ttcp dport %[1]d drop\n\t}\n}\n", port)
	return b.String(), nil
}

// readNoFollow reads a small file, refusing a link: the relay's folder is writable by the relay, and root
// reads from it.
func readNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxFile {
		return nil, fmt.Errorf("%s: not a small regular file", path)
	}
	b := make([]byte, st.Size())
	_, err = f.ReadAt(b, 0)
	return b, err
}

// LoadHost reads root's settings. found is false when there's none: the relay doesn't manage a firewall.
func LoadHost(path string) (h *Host, found bool, err error) {
	h = &Host{}
	found, err = store.Load(path, h)
	if err == nil && found && (h.Port < 1 || h.Port > 65535) {
		err = fmt.Errorf("%s: port %d", path, h.Port)
	}
	return h, found, err
}

// Store is the relay's list.
type Store struct {
	Dir  store.Dir
	Host *Host // root's settings, read at start
	Now  func() time.Time
	mu   sync.Mutex
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Read is the relay's entries in force.
func (s *Store) Read() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

func (s *Store) read() ([]Entry, error) {
	var l list
	if _, err := store.Load(s.Dir.Path(FileName), &l); err != nil {
		return nil, err
	}
	return Live(l.Entries, s.now()), nil
}

func (s *Store) write(entries []Entry) error {
	return store.Save(s.Dir.Path(FileName), list{Entries: entries}, 0o600)
}

// Add allows ip for d (0: until removed), replacing any entry it had.
func (s *Store) Add(ip, label, by string, d time.Duration) (Entry, error) {
	a, err := ParseIP(ip)
	if err != nil {
		return Entry{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.read()
	if err != nil {
		return Entry{}, err
	}
	now := s.now().UTC().Truncate(time.Second)
	e := Entry{IP: a.String(), Label: CleanLabel(label), By: by, At: now}
	if d > 0 {
		t := now.Add(d)
		e.Expires = &t
	}
	cur = slices.DeleteFunc(cur, func(x Entry) bool { return x.IP == e.IP })
	if len(cur) >= maxEntries {
		return Entry{}, errors.New("too many addresses: remove some first")
	}
	return e, s.write(append(cur, e))
}

// Remove takes ip off the relay's list. found is false when it wasn't on it.
func (s *Store) Remove(ip string) (found bool, err error) {
	a, err := ParseIP(ip)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.read()
	if err != nil {
		return false, err
	}
	n := len(cur)
	cur = slices.DeleteFunc(cur, func(x Entry) bool { return x.IP == a.String() })
	if len(cur) == n {
		return false, nil
	}
	return true, s.write(cur)
}

// Prune drops expired entries from the file, so it doesn't grow; the kernel has dropped them already.
func (s *Store) Prune() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var l list
	if _, err := store.Load(s.Dir.Path(FileName), &l); err != nil {
		return err
	}
	live := Live(l.Entries, s.now())
	if len(live) == len(l.Entries) {
		return nil
	}
	return s.write(live)
}

// ApplyScript is what root runs: root's entries and the relay's, checked, as one nftables script. With
// no entries at all, it refuses: that would shut out every admin.
func ApplyScript(host *Host, dataDir store.Dir, now time.Time) (string, error) {
	entries := slices.Clone(host.Entries)
	if b, err := readNoFollow(dataDir.Path(FileName)); err == nil {
		var l list
		if err := json.Unmarshal(b, &l); err != nil {
			return "", fmt.Errorf("%s: %w", FileName, err)
		}
		if len(l.Entries) > maxEntries {
			l.Entries = l.Entries[:maxEntries]
		}
		entries = append(entries, l.Entries...)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if len(Live(entries, now)) == 0 {
		return "", errors.New("no address would be allowed; not shutting everyone out")
	}
	return Script(host.Port, entries, now)
}
