package offload

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// A pair may let the follower listen on some of its own loopback ports for the leader's key, so a job there can
// reach the same port on the leader while the leader follows it (offload run --forward). The leader's config
// lists the ports it shares; the follower's authorized_keys line lists the ports it lets the key listen on. Both
// must name a port before it works. While such a job runs, anything on the follower can reach that port on the
// leader.

// CheckForwards says whether ports is a list the pair's key line can hold: each a port from 1024 to 65535, once.
func CheckForwards(ports []int) error {
	if len(ports) > 8 {
		return errors.New("a link may share at most 8 ports")
	}
	seen := map[int]bool{}
	for _, p := range ports {
		if p < 1024 || p > 65535 {
			return fmt.Errorf("%d isn't a port from 1024 to 65535", p)
		}
		if seen[p] {
			return fmt.Errorf("port %d is listed twice", p)
		}
		seen[p] = true
	}
	return nil
}

func sortedPorts(ports []int) []int {
	out := append([]int(nil), ports...)
	sort.Ints(out)
	return out
}

// forwardOptions are the key options that let it listen on these loopback ports and nothing more: no -L, so
// it can't open connections from the follower to anywhere.
//
// sshd has no "none" for permitopen in authorized_keys: it calls that a bad option and ignores the whole line,
// so the pair's key stops working (Fleet 0.2.21 and 0.2.22 wrote it). One place nothing listens on stands in:
// 0.0.0.0 port 1. A line in that old form is still Fleet's, so an update can put it right.
const (
	openNothing     = `permitopen="0.0.0.0:1",`
	pastOpenNothing = `permitopen="none",`
)

func forwardOptions(ports []int) string {
	return forwardOptionsWith(ports, openNothing)
}

func forwardOptionsWith(ports []int, open string) string {
	if len(ports) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`port-forwarding,` + open)
	for _, p := range sortedPorts(ports) {
		fmt.Fprintf(&b, `permitlisten="127.0.0.1:%d",`, p)
	}
	return b.String()
}

// fleetPorts gives the ports of a line Fleet wrote for this key, and whether it is one: AuthorizedLine for some
// list of ports. Anything else is a line a person wrote, which Fleet never changes.
func fleetPorts(home, key, line string) ([]int, bool) {
	ports, _, ok := fleetLine(home, key, line)
	return ports, ok
}

// pastLine says whether a line Fleet wrote is in the form sshd refuses (permitopen="none").
func pastLine(home, key, line string) bool {
	_, form, ok := fleetLine(home, key, line)
	return ok && form != ""
}

// fleetLine is fleetPorts, with the line as Fleet writes it now (form "") or wrote it in 0.2.21 and 0.2.22
// (form: the full line in that form, with no comment).
func fleetLine(home, key, line string) ([]int, string, bool) {
	rest, ok := strings.CutPrefix(line, "restrict,")
	if !ok {
		return nil, "", false
	}
	var ports []int
	open := ""
	for _, o := range []string{openNothing, pastOpenNothing} {
		if strings.HasPrefix(rest, "port-forwarding,"+o) {
			open = o
		}
	}
	if after, ok := strings.CutPrefix(rest, "port-forwarding,"+open); ok && open != "" {
		rest = after
		for {
			after, ok := strings.CutPrefix(rest, `permitlisten="127.0.0.1:`)
			if !ok {
				break
			}
			end := strings.Index(after, `",`)
			if end < 1 {
				return nil, "", false
			}
			p, err := strconv.Atoi(after[:end])
			if err != nil || strconv.Itoa(p) != after[:end] {
				return nil, "", false
			}
			ports = append(ports, p)
			rest = after[end+2:]
		}
		if len(ports) == 0 {
			return nil, "", false
		}
	}
	if CheckForwards(ports) != nil {
		return nil, "", false
	}
	want := AuthorizedLine(home, key, ports)
	form := ""
	if open == pastOpenNothing {
		want = fmt.Sprintf(`restrict,%scommand="/usr/bin/python3 -I %s" %s`, forwardOptionsWith(ports, pastOpenNothing),
			filepath.Join(home, "offload", "entry.py"), key)
		form = want
	}
	// A comment after the key may follow, as Checks.Follower allows.
	if line != want && !strings.HasPrefix(line, want+" ") {
		return nil, "", false
	}
	return ports, form, true
}

// keyComment is what follows the key on a line Fleet wrote: "" or a space and a comment.
func keyComment(home, key, line string) string {
	ports, form, _ := fleetLine(home, key, line)
	if form != "" {
		return line[len(form):]
	}
	return line[len(AuthorizedLine(home, key, ports)):]
}

func samePorts(a, b []int) bool {
	a, b = sortedPorts(a), sortedPorts(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func portsText(ports []int) string {
	if len(ports) == 0 {
		return "none"
	}
	var s []string
	for _, p := range sortedPorts(ports) {
		s = append(s, strconv.Itoa(p))
	}
	return strings.Join(s, ", ")
}

// pairKeyLine is the one line in authorized_keys that holds the pair's key, or an error if there's none or more.
func pairKeyLine(data []byte, key string) (string, error) {
	body := strings.Fields(key)[1]
	var found []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") && strings.Contains(l, body) {
			found = append(found, l)
		}
	}
	switch len(found) {
	case 0:
		return "", errors.New("the link's key isn't in ~/.ssh/authorized_keys")
	case 1:
		return found[0], nil
	}
	return "", errors.New("the link's key is in ~/.ssh/authorized_keys more than once")
}

// keyLineStep is the update's step that changes which ports the pair's key may listen on, or nil if the line
// already has the pair's ports. A line Fleet didn't write is never changed.
func keyLineStep(home string, t Task) (*Step, error) {
	if err := CheckForwards(t.Forwards); err != nil {
		return nil, err
	}
	if !ed25519Key.MatchString(t.PairKey) {
		if len(t.Forwards) == 0 {
			return nil, nil // no ports asked for, and no key to look for: what's there stays
		}
		return nil, errors.New("the relay gave no approved key for this link")
	}
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	line := ""
	if err == nil {
		line, err = pairKeyLine(data, t.PairKey)
	}
	if err != nil {
		if len(t.Forwards) == 0 {
			return nil, nil // Fleet's checks say what's wrong with the key; there are no ports to take away here
		}
		return nil, fmt.Errorf("the link's ports can't be set: %v", err)
	}
	now, ok := fleetPorts(home, t.PairKey, line)
	if !ok && len(t.Forwards) == 0 {
		return nil, nil
	}
	if !ok {
		return nil, errors.New("the link's key in ~/.ssh/authorized_keys isn't in the form Fleet wrote, so it won't be changed")
	}
	broken := pastLine(home, t.PairKey, line)
	if samePorts(now, t.Forwards) && !broken {
		return nil, nil
	}
	why := "Lets the leader's link key listen only on this Mac's 127.0.0.1 ports " + portsText(t.Forwards) +
		", so a job here can reach the same port on the leader while the leader follows it. While such a job runs, " +
		"anything on this Mac can reach that port on the leader."
	if len(t.Forwards) == 0 {
		why = "Takes away the link key's ports (" + portsText(now) + "): no job here can reach the leader's ports any more."
	}
	if broken {
		why = "Repairs the link key's line, which this Mac's sshd ignores: an earlier Fleet wrote permitopen=\"none\", " +
			"which sshd calls a bad option, so the leader can't connect. " + why
	}
	return &Step{Name: "update_pair_key", Asks: true, Input: map[string]string{"path": "~/.ssh/authorized_keys",
		"replaces": line, "line": AuthorizedLine(home, t.PairKey, t.Forwards),
		"backup": "~/.ssh/authorized_keys.before-fleet-" + t.Run}, Why: why}, nil
}

// ReplacePairKey puts the pair's key line with these ports in place of the one Fleet wrote before, after a
// backup. If the key is there in a form Fleet didn't write, or more than once, nothing is changed.
func ReplacePairKey(home, key string, ports []int, backupAt string) (string, error) {
	if !ed25519Key.MatchString(key) {
		return "", errors.New("the relay's key for this link isn't a bare ed25519 key")
	}
	if err := CheckForwards(ports); err != nil {
		return "", err
	}
	ssh := filepath.Join(home, ".ssh")
	path := filepath.Join(ssh, "authorized_keys")
	if err := ownFolder(ssh); err != nil {
		return "", fmt.Errorf("~/.ssh: %w", err)
	}
	old, err := ownFile(path, false)
	if err != nil {
		return "", fmt.Errorf("~/.ssh/authorized_keys: %w", err)
	}
	line, err := pairKeyLine(old, key)
	if err != nil {
		return "", err
	}
	if _, ok := fleetPorts(home, key, line); !ok {
		return "", errors.New("the link's key in ~/.ssh/authorized_keys isn't in the form Fleet wrote, so nothing was changed")
	}
	want := AuthorizedLine(home, key, ports) + keyComment(home, key, line) // the comment stays
	if line == want {
		return "The link's key already had these ports.", nil
	}
	backup := expand(home, backupAt)
	if !strings.HasPrefix(backupAt, "~/.ssh/authorized_keys.before-fleet-") || filepath.Dir(backup) != ssh {
		return "", errors.New("the backup isn't beside it")
	}
	note, err := guardKeyLine(want, key)
	if err != nil {
		return "", err
	}
	var out []string
	for _, l := range strings.SplitAfter(string(old), "\n") {
		if strings.TrimSpace(l) == line {
			nl := ""
			if strings.HasSuffix(l, "\n") {
				nl = "\n"
			}
			l = want + nl
		}
		out = append(out, l)
	}
	if err := writeNew(backup, old); err != nil {
		return "", fmt.Errorf("the backup can't be made: %w", err)
	}
	if err := replaceFile(path, []byte(strings.Join(out, ""))); err != nil {
		return "", err
	}
	return fmt.Sprintf("The link's key may now listen on ports: %s (backup: %s).%s", portsText(ports), backupAt, note), nil
}
