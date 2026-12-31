package server

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"golang.org/x/crypto/ssh"
)

var errRefused = errors.New("not allowed")

// bare is a public key as one line without its comment: "ssh-ed25519 AAAA…".
func bare(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

// Authorize is the gateway's rule for every SSH login:
//
//   - tunnel and boxhost: an active Mac's own key, which may hold its own ports for its mode, and nothing
//     else. A Mac's login must match its mode, as today's key files do.
//
//   - admin: a person's key from admin_keys.json, which may open the ssh port of each Mac whose owner
//     allows that person the terminal, and the vnc port of each that allows them the screen.
//
//   - agents: the agents server's key from compute.json, which may hold the agents API port and open each
//     container Mac's VM SSH port.
//
//   - slots: a lease holder's key, which may open the relay port of each of its leases that is ready (or
//     ending after it was ready). The Mac's own login may hold those ports, on connections of their own.
//
//   - offload: an offload pair's leader key, which an admin approved, may open its follower's SSH port, while
//     the pair is set up and the follower's owner allows the leader's. A state file that can't be read opens nothing.
func (s *Server) Authorize(user string, key ssh.PublicKey) (*sshgw.Grant, error) {
	line := bare(key)
	if s.OnlyTerminals && user != machines.RelayUser(machines.ModeTerminals) {
		return nil, errRefused // Macs' tunnels, and no other login
	}
	switch user {
	case "tunnel", "boxhost":
		ms, err := s.Registry.Active()
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if m.Pubkey != line || machines.RelayUser(m.ModeOf()) != user {
				continue
			}
			if s.OnlyTerminals && m.ModeOf() != machines.ModeTerminals {
				return nil, errRefused
			}
			g := &sshgw.Grant{Who: "machine:" + m.ID, Listen: map[int]bool{}}
			for _, p := range machines.ModePorts(m.ModeOf(), m.Index) {
				g.Listen[p] = true
			}
			if user == "boxhost" {
				g.Open = sshgw.PortSet(machines.AgentsAPIPort)
			}
			// Each of its leases its holder may reach now, carried on a connection of its own, tagged
			// with the lease: a port handed to another lease ends the old one's route.
			g.Tags = map[int]string{}
			for port, r := range s.reachable() {
				if r.MachineID == m.ID && machines.Managed(m.ModeOf()) {
					g.Listen[port], g.Tags[port] = true, r.Lease
				}
			}
			return g, nil
		}
	case "slots":
		// A lease holder's key may open the relay port of each of its leases it may reach now.
		g := &sshgw.Grant{Open: map[int]bool{}, Tags: map[int]string{}}
		for port, r := range s.reachable() {
			if r.Key == line {
				g.Who, g.Open[port], g.Tags[port] = "slots:"+r.Consumer, true, r.Lease
			}
		}
		if len(g.Open) == 0 {
			return nil, errRefused
		}
		return g, nil
	case "offload":
		// A pair's leader, with the key an admin approved, may open its follower's SSH port: nothing else. The
		// tag is the pair and its key, so a new key for a pair counts as a new holder.
		for _, o := range s.opens() {
			if o.Key == line {
				return &sshgw.Grant{Who: "offload:" + o.Pair, Open: sshgw.PortSet(o.Port),
					Tags: map[int]string{o.Port: o.Pair + " " + o.Key}}, nil
			}
		}
		return nil, errRefused
	case "agents":
		c := s.compute()
		if c.AgentsPubkey == "" || c.AgentsPubkey != line {
			return nil, errRefused
		}
		ms, err := s.Registry.Active()
		if err != nil {
			return nil, err
		}
		g := &sshgw.Grant{Who: "agents", Listen: sshgw.PortSet(machines.AgentsAPIPort), Open: map[int]bool{}}
		for _, m := range ms {
			if machines.RunsVM(m.ModeOf()) {
				g.Open[m.Ports().VMSSH] = true
			}
		}
		return g, nil
	case "admin":
		k, err := s.AdminKeys.Find(line)
		if err != nil || k == nil {
			return nil, errRefused
		}
		if p, err := s.People.Get(k.Person); err != nil || p == nil {
			return nil, errRefused
		}
		ms, err := s.Registry.Active()
		if err != nil {
			return nil, err
		}
		g := &sshgw.Grant{Who: "person:" + k.Person + ":" + k.ID, Person: k.Person, Open: map[int]bool{}, Exec: s.adminExec(k.Person)}
		o := s.owners()
		for _, m := range ms {
			if !machines.WholeMac(m.ModeOf()) {
				continue
			}
			if o.May(k.Person, m, machines.Terminal) {
				g.Open[m.Ports().SSH] = true
			}
			if o.May(k.Person, m, machines.Screen) {
				g.Open[m.Ports().VNC] = true
			}
		}
		return g, nil
	}
	return nil, errRefused
}

// AdminKey is one person's SSH key for the admin login: the fleet CLI's hop to their Macs.
type AdminKey struct {
	ID     string `json:"id"`
	Person string `json:"person"`
	Name   string `json:"name"`
	Key    string `json:"key"` // bare
	Added  int64  `json:"added"`
}

// AdminKeys is admin_keys.json.
type AdminKeys struct {
	Dir store.Dir
	mu  sync.Mutex
}

func (a *AdminKeys) path() string { return a.Dir.Path("admin_keys.json") }

func (a *AdminKeys) load() ([]AdminKey, error) {
	var ks []AdminKey
	_, err := store.Load(a.path(), &ks)
	return ks, err
}

func (a *AdminKeys) save(ks []AdminKey) error {
	if ks == nil {
		ks = []AdminKey{}
	}
	return store.Save(a.path(), ks, 0o600)
}

// Find returns the key line's entry, or nil.
func (a *AdminKeys) Find(line string) (*AdminKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ks, err := a.load()
	if err != nil {
		return nil, err
	}
	for _, k := range ks {
		if k.Key == line {
			return &k, nil
		}
	}
	return nil, nil
}

// Of lists a person's keys.
func (a *AdminKeys) Of(person string) ([]AdminKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ks, err := a.load()
	out := []AdminKey{} // [] in JSON, not null, when there are none
	for _, k := range ks {
		if k.Person == person {
			out = append(out, k)
		}
	}
	return out, err
}

// Add keeps a person's key. The text is an authorized_keys line; only ed25519 and ECDSA keys are taken.
func (a *AdminKeys) Add(person, name, text string) (*AdminKey, error) {
	pk, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || strings.TrimSpace(string(rest)) != "" {
		return nil, httpx.Fail(400, "paste one public key, as in ~/.ssh/id_ed25519.pub")
	}
	switch pk.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
	default:
		return nil, httpx.Fail(400, "use an ed25519 or ECDSA key")
	}
	if name == "" {
		name = comment
	}
	if name == "" {
		name = pk.Type()
	}
	if !machines.PlainText(name) {
		return nil, httpx.Fail(400, "a name is short, plain text")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ks, err := a.load()
	if err != nil {
		return nil, err
	}
	line := bare(pk)
	if slices.ContainsFunc(ks, func(k AdminKey) bool { return k.Key == line }) {
		return nil, httpx.Fail(409, "that key is already added")
	}
	k := AdminKey{ID: machines.NewKey()[:12], Person: person, Name: name, Key: line, Added: time.Now().Unix()}
	return &k, a.save(append(ks, k))
}

// Remove drops a key. Only its owner, or an admin, may.
func (a *AdminKeys) Remove(id string, by *auth.Person) (*AdminKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ks, err := a.load()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(ks, func(k AdminKey) bool { return k.ID == id })
	if i < 0 || (ks[i].Person != by.ID && !by.IsAdmin()) {
		return nil, httpx.Fail(404, "no such key")
	}
	k := ks[i]
	return &k, a.save(slices.Delete(ks, i, i+1))
}

// RemovePerson drops every key of a person who left.
func (a *AdminKeys) RemovePerson(person string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	ks, err := a.load()
	if err != nil {
		return err
	}
	return a.save(slices.DeleteFunc(ks, func(k AdminKey) bool { return k.Person == person }))
}
