//go:build darwin

// These tests run the agent's own enrollment and tunnel code against the relay, and that code builds
// only for macOS.

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/enroll"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) ssh.Signer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func echoServer(t *testing.T, hello string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, hello+"\n")
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// relay is a whole relay in the test: HTTP, SSH and state in a temp folder.
type relay struct {
	t       *testing.T
	s       *Server
	http    *httptest.Server
	sshAddr string
	host    ssh.Signer
}

func newRelay(t *testing.T, set ...func(*Server)) *relay {
	dir := store.Dir(t.TempDir())
	people := &auth.People{Dir: dir}
	wa, _ := webauthn.New(&webauthn.Config{RPID: "127.0.0.1", RPDisplayName: "Fleet", RPOrigins: []string{"http://127.0.0.1"}})
	rl := &relay{t: t, host: newSigner(t)}
	s := &Server{Dir: dir, Registry: &machines.Registry{Dir: dir}, People: people,
		Auth: &auth.Service{People: people, WebAuthn: wa}, AdminKeys: &AdminKeys{Dir: dir}, Plain: true,
		Updates: &Updates{Dir: dir}, Vaults: &Vaults{Dir: dir}, Slots: &Slots{Dir: dir}, Offload: &Offload{Dir: dir},
		HostKey: bare(rl.host.PublicKey()), AdminPubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q fleet-admin",
		Static: fstest.MapFS{
			"index.html":         {Data: []byte("dashboard")},
			"term.html":          {Data: []byte("terminal page")},
			"assets/app-1234.js": {Data: []byte("js")},
		}}
	for _, f := range set {
		f(s)
	}
	s.Gateway = &sshgw.Gateway{HostKey: rl.host, Authorize: s.Authorize, Allowed: s.StreamAllowed, Logf: t.Logf}
	s.Auth.Removing = s.Registry.RemovePerson
	s.Auth.Removed = func(id string) { s.AdminKeys.RemovePerson(id); s.Gateway.Recheck() }
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Gateway.Serve(ln)
	rl.sshAddr = ln.Addr().String()
	_, port, _ := net.SplitHostPort(rl.sshAddr)
	fmt.Sscan(port, &s.SSHPort)
	rl.http = httptest.NewUnstartedServer(nil)
	s.Host = rl.http.Listener.Addr().String()
	rl.http.Config.Handler = s.Handler()
	rl.http.Start()
	rl.s = s
	t.Cleanup(func() { rl.http.Close(); s.Gateway.Close() })
	tunnel.LocalSSH = echoServer(t, "SSH-2.0-mac")
	tunnel.LocalVNC = echoServer(t, "RFB 003.008")
	return rl
}

type browser struct {
	*http.Client
	rl *relay
}

func (rl *relay) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{&http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, rl}
}

func (b *browser) do(method, path string, body any, hdr ...string) (*http.Response, []byte) {
	b.rl.t.Helper()
	var rd io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, b.rl.http.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != "GET" {
		req.Header.Set("X-Fleet-Request", "1")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	res, err := b.Do(req)
	if err != nil {
		b.rl.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res, out
}

func (rl *relay) owner() *browser {
	b := rl.browser()
	code, _ := rl.s.People.NewSetupCode()
	if res, body := b.do("POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"}); res.StatusCode != 200 {
		rl.t.Fatalf("setup: %d %s", res.StatusCode, body)
	}
	return b
}

func (rl *relay) member(owner *browser) *browser { return rl.invited(owner, "member", "Max") }

func (rl *relay) invited(owner *browser, role, name string) *browser {
	_, body := owner.do("POST", "/api/people/invites", map[string]string{"role": role})
	var inv struct{ Link string }
	json.Unmarshal(body, &inv)
	b := rl.browser()
	tok := strings.TrimPrefix(inv.Link, "/invite#")
	if res, body := b.do("POST", "/api/auth/invite", map[string]string{"token": tok, "name": name}); res.StatusCode != 200 {
		rl.t.Fatalf("invite: %d %s", res.StatusCode, body)
	}
	return b
}

// id is the person signed in.
func (b *browser) id() string {
	_, body := b.do("GET", "/api/me", nil)
	var me struct{ ID string }
	json.Unmarshal(body, &me)
	return me.ID
}

// mac is a Mac's agent: the real enrollment client and tunnel, with a stand-in for its web handler.
type mac struct {
	cfg    *config.Config
	signer ssh.Signer
	cancel context.CancelFunc
	mu     sync.Mutex
	seen   []*http.Request
	status map[string]any // what /status answers, when a test sets it
	fterm  string         // the socket its Fleet Terminal listens on
}

func (m *mac) says(status map[string]any) {
	m.mu.Lock()
	m.status = status
	m.mu.Unlock()
}

func (m *mac) handler() http.Handler {
	up := websocket.Upgrader{CheckOrigin: term.SameOrigin}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{id}/status", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		status := m.status
		m.mu.Unlock()
		if status == nil {
			status = map[string]any{"version": "1.4.0", "system": map[string]any{"cpu": 3},
				"sessions": []any{map[string]any{"id": "s1"}}}
		}
		json.NewEncoder(w).Encode(status)
	})
	mux.HandleFunc("/{id}/display", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.seen = append(m.seen, r)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		http.SetCookie(w, &http.Cookie{Name: "evil", Value: "1"})
		fmt.Fprint(w, `{"mode":"fit"}`)
	})
	mux.HandleFunc("/{id}/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			t, b, err := c.ReadMessage()
			if err != nil {
				return
			}
			c.WriteMessage(t, append([]byte("echo:"), b...))
		}
	})
	mux.Handle("/{id}/ft/", &term.Fterm{Sock: m.fterm})
	return term.RequireAgentKey(m.cfg.AgentKey, mux)
}

func (rl *relay) join(owner *browser, id string) *mac { return rl.joinAs(owner, id, "") }

func (rl *relay) joinAs(owner *browser, id, mode string) *mac {
	rl.t.Helper()
	signer := newSigner(rl.t)
	ctx := context.Background()
	started, err := enroll.Start(ctx, rl.http.URL, enroll.Request{Hostname: "Studio", Model: "Mac16,9", Arch: "arm64",
		OS: "macOS 26.2", MacUser: "pat", Pubkey: bare(signer.PublicKey()), Mode: mode})
	if err != nil {
		rl.t.Fatal(err)
	}
	res, body := owner.do("POST", "/api/enrollments/"+started.Request+"/approve",
		map[string]any{"code": started.PairingCode, "id": id})
	if res.StatusCode != 200 {
		rl.t.Fatalf("approve: %d %s", res.StatusCode, body)
	}
	result, err := enroll.Wait(ctx, rl.http.URL, started, nil)
	if err != nil {
		rl.t.Fatal(err)
	}
	cfg, err := enroll.Apply(filepath.Join(rl.t.TempDir()), result)
	if err != nil {
		rl.t.Fatal(err)
	}
	short, err := os.MkdirTemp("/tmp", "ft") // a socket's path has to be short
	if err != nil {
		rl.t.Fatal(err)
	}
	rl.t.Cleanup(func() { os.RemoveAll(short) })
	m := &mac{cfg: cfg, signer: signer, fterm: short + "/fleet.sock"}
	tctx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	rl.t.Cleanup(cancel)
	go tunnel.Run(tctx, cfg, signer, m.handler(), func(tunnel.State) {})
	rl.waitOnline(cfg.Ports.Web, true)
	return m
}

func (rl *relay) waitOnline(port int, want bool) {
	rl.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for rl.s.Gateway.Online(port) != want {
		if time.Now().After(deadline) {
			rl.t.Fatalf("port %d online != %v", port, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (rl *relay) dialWS(b *browser, path string, origin string) (*websocket.Conn, *http.Response, error) {
	u := strings.Replace(rl.http.URL, "http://", "ws://", 1) + path
	hdr := http.Header{}
	if origin != "" {
		hdr.Set("Origin", origin)
	}
	d := websocket.Dialer{Jar: b.Jar, HandshakeTimeout: 5 * time.Second}
	return d.Dial(u, hdr)
}

func TestAMacJoinsAndTheDashboardReachesIt(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	m := rl.join(owner, "studio")

	// The approval told the Mac everything it needs, and the agent took it as its config.
	if m.cfg.Relay.Port != rl.s.SSHPort || m.cfg.Relay.User != "tunnel" || m.cfg.Ports != (config.Ports{SSH: 2222, Web: 7681, VNC: 5901}) {
		t.Fatalf("config = %+v", m.cfg)
	}

	// The machine list reads the Mac's status through its tunnel.
	_, body := owner.do("GET", "/api/machines", nil)
	var list []map[string]any
	json.Unmarshal(body, &list)
	if len(list) != 1 || list[0]["online"] != true || list[0]["version"] != "1.4.0" || list[0]["label"] != "Studio" {
		t.Fatalf("machines = %s", body)
	}

	// /display: forced to JSON and sandboxed, the Mac's cookie dropped, the browser's cookies never sent to
	// the Mac, and the agent key added.
	res, body := owner.do("GET", "/studio/display", nil, "X-Fleet-Agent-Key", "forged")
	if res.StatusCode != 200 || string(body) != `{"mode":"fit"}` || res.Header.Get("Content-Type") != "application/json" ||
		res.Header.Get("Set-Cookie") != "" || res.Header.Values("Content-Security-Policy")[0] != "sandbox; default-src 'none'" || len(res.Header.Values("Content-Security-Policy")) != 1 {
		t.Fatalf("display = %d %v %s", res.StatusCode, res.Header, body)
	}
	m.mu.Lock()
	seen := m.seen[0]
	m.mu.Unlock()
	if seen.Header.Get("Cookie") != "" {
		t.Fatal("the browser's session cookie reached the Mac")
	}

	// The terminal socket: same-origin only.
	origin := rl.http.URL
	c, _, err := rl.dialWS(owner, "/studio/ws", origin)
	if err != nil {
		t.Fatal(err)
	}
	c.WriteMessage(websocket.TextMessage, []byte("hi"))
	if _, b, err := c.ReadMessage(); err != nil || string(b) != "echo:hi" {
		t.Fatalf("ws = %q %v", b, err)
	}
	c.Close()
	if _, res, err := rl.dialWS(owner, "/studio/ws", "https://evil.example"); err == nil || res.StatusCode != 403 {
		t.Fatalf("a cross-site socket: %v", err)
	}
	// A plain GET to the terminal port isn't proxied: a Mac can't serve a page on the dashboard's origin.
	if res, _ := owner.do("GET", "/studio/ws", nil); res.StatusCode != 404 {
		t.Fatalf("plain GET /ws = %d", res.StatusCode)
	}
	if res, body := owner.do("GET", "/studio/", nil); string(body) != "terminal page" {
		t.Fatalf("/studio/ = %d %s", res.StatusCode, body)
	}

	// The screen: noVNC's socket reaches Screen Sharing, is listed, and an admin can end it.
	v, _, err := rl.dialWS(owner, "/studio/vnc", origin)
	if err != nil {
		t.Fatal(err)
	}
	if _, b, err := v.ReadMessage(); err != nil || string(b) != "RFB 003.008\n" {
		t.Fatalf("vnc = %q %v", b, err)
	}
	_, body = owner.do("GET", "/api/machines", nil)
	json.Unmarshal(body, &list)
	screens := list[0]["screens"].([]any)
	if len(screens) != 1 || screens[0].(map[string]any)["kind"] != "web" {
		t.Fatalf("screens = %v", list[0]["screens"])
	}
	id := int(screens[0].(map[string]any)["id"].(float64))
	if res, body := owner.do("POST", fmt.Sprintf("/api/machines/studio/screens/%d/end", id), nil); res.StatusCode != 200 {
		t.Fatalf("end = %d %s", res.StatusCode, body)
	}
	v.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := v.ReadMessage(); err == nil {
		t.Fatal("an ended screen still reads")
	}
}

func TestSignInGate(t *testing.T) {
	rl := newRelay(t)
	anon := rl.browser()
	if res, _ := anon.do("GET", "/api/machines", nil); res.StatusCode != 401 {
		t.Fatalf("anonymous /api/machines = %d", res.StatusCode)
	}
	if res, _ := anon.do("GET", "/", nil); res.StatusCode != 302 || !strings.HasPrefix(res.Header.Get("Location"), "/signin") {
		t.Fatalf("anonymous / = %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := anon.do("GET", "/assets/app-1234.js", nil); res.StatusCode != 200 || !strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("assets = %d %v", res.StatusCode, res.Header)
	}
	if res, _ := anon.do("GET", "/enroll", nil); res.StatusCode != 200 {
		t.Fatalf("/enroll = %d", res.StatusCode)
	}
	owner := rl.owner()
	if res, _ := owner.do("POST", "/api/me/keys", map[string]string{"key": "x"}, "X-Fleet-Request", ""); res.StatusCode != 403 {
		t.Fatalf("a write without X-Fleet-Request = %d", res.StatusCode)
	}
	if res, _ := owner.do("GET", "/api/nothing", nil); res.StatusCode != 404 {
		t.Fatalf("unknown API path = %d", res.StatusCode)
	}
	if _, body := owner.do("GET", "/api/me/keys", nil); string(body) != "[]" {
		t.Fatalf("no keys = %s, want [] for the dashboard", body)
	}
	if res, body := owner.do("GET", "/api/me", nil); !strings.Contains(string(body), `"role":"owner"`) {
		t.Fatalf("me = %d %s", res.StatusCode, body)
	}
	res, _ := owner.do("GET", "/", nil)
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "connect-src 'self' ws://"+rl.s.Host) {
		t.Fatalf("CSP = %q", res.Header.Get("Content-Security-Policy"))
	}
}

func TestMembersCantChangeTheFleet(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	rl.join(owner, "studio")
	member := rl.member(owner)
	if res, _ := member.do("GET", "/api/machines", nil); res.StatusCode != 200 {
		t.Fatalf("a member lists machines = %d", res.StatusCode)
	}
	if res, _ := member.do("POST", "/api/machines/studio/revoke", nil); res.StatusCode != 403 {
		t.Fatalf("a member revokes = %d", res.StatusCode)
	}
	started, _ := enroll.Start(context.Background(), rl.http.URL, enroll.Request{Hostname: "Air", Model: "Mac15,12",
		Arch: "arm64", OS: "macOS 26.2", MacUser: "pat", Pubkey: bare(newSigner(t).PublicKey())})
	if res, _ := member.do("POST", "/api/enrollments/"+started.Request+"/approve",
		map[string]any{"code": started.PairingCode, "id": "air"}); res.StatusCode != 403 {
		t.Fatalf("a member approves = %d", res.StatusCode)
	}
}

func TestRevokingClosesTheTunnelAtOnce(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	m := rl.join(owner, "studio")
	if res, body := owner.do("POST", "/api/machines/studio/revoke", nil); res.StatusCode != 200 {
		t.Fatalf("revoke = %d %s", res.StatusCode, body)
	}
	rl.waitOnline(m.cfg.Ports.Web, false)
	time.Sleep(1500 * time.Millisecond) // the agent retries after a second
	if rl.s.Gateway.Online(m.cfg.Ports.Web) {
		t.Fatal("a revoked Mac is back")
	}
	if res, _ := owner.do("GET", "/studio/display", nil); res.StatusCode != 404 {
		t.Fatalf("a revoked Mac's route = %d", res.StatusCode)
	}
}

func TestReplacingAMacDropsTheOldOne(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	old := rl.join(owner, "studio")
	signer := newSigner(t)
	started, _ := enroll.Start(context.Background(), rl.http.URL, enroll.Request{Hostname: "Studio 2", Model: "Mac16,9",
		Arch: "arm64", OS: "macOS 26.2", MacUser: "pat", Pubkey: bare(signer.PublicKey())})
	if res, _ := owner.do("POST", "/api/enrollments/"+started.Request+"/approve",
		map[string]any{"code": started.PairingCode, "id": "studio"}); res.StatusCode != 409 {
		t.Fatalf("approving onto a taken id without replace = %d", res.StatusCode)
	}
	if res, body := owner.do("POST", "/api/enrollments/"+started.Request+"/approve",
		map[string]any{"code": started.PairingCode, "id": "studio", "replace": true}); res.StatusCode != 200 {
		t.Fatalf("replace = %d %s", res.StatusCode, body)
	}
	rl.waitOnline(old.cfg.Ports.Web, false)
}

func TestAdminKeysOpenMacsOverSSH(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	m := rl.join(owner, "studio")
	k := newSigner(t)
	line := string(ssh.MarshalAuthorizedKey(k.PublicKey()))
	if res, _ := owner.do("POST", "/api/me/keys", map[string]string{"key": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ"}); res.StatusCode != 400 {
		t.Fatalf("a bad key = %d", res.StatusCode)
	}
	res, body := owner.do("POST", "/api/me/keys", map[string]string{"key": line, "name": "laptop"})
	if res.StatusCode != 201 {
		t.Fatalf("add key = %d %s", res.StatusCode, body)
	}
	var added AdminKey
	json.Unmarshal(body, &added)

	client, err := ssh.Dial("tcp", rl.sshAddr, &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.PublicKeys(k)},
		HostKeyCallback: ssh.FixedHostKey(rl.host.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := client.Dial("tcp", fmt.Sprintf("localhost:%d", m.cfg.Ports.SSH))
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if l, _ := bufio.NewReader(c).ReadString('\n'); l != "SSH-2.0-mac\n" {
		t.Fatalf("ssh port said %q", l)
	}
	if _, err := client.Dial("tcp", fmt.Sprintf("localhost:%d", m.cfg.Ports.Web)); err == nil {
		t.Fatal("the admin login opened a Mac's web port")
	}
	// Removing the key ends its login.
	if res, _ := owner.do("DELETE", "/api/me/keys/"+added.ID, nil); res.StatusCode != 200 {
		t.Fatalf("remove = %d", res.StatusCode)
	}
	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the login outlived its key")
	}
}

func TestTheAgentKeyHeaderMatchesTheAgents(t *testing.T) {
	if agentKeyHeader != term.AgentKeyHeader {
		t.Fatalf("relay sends %q, agent reads %q", agentKeyHeader, term.AgentKeyHeader)
	}
}

// The fleet CLI's commands on the admin login: the machine list and the relay's own SSH details for
// fleet sync, a wait that ends with its channel, and compute hosts for admins only.
func TestTheAdminLoginAnswersTheCLIsCommands(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	rl.join(owner, "studio")
	login := func(b *browser) *ssh.Client {
		k := newSigner(t)
		if res, body := b.do("POST", "/api/me/keys", map[string]string{"key": string(ssh.MarshalAuthorizedKey(k.PublicKey()))}); res.StatusCode != 201 {
			t.Fatalf("add key = %d %s", res.StatusCode, body)
		}
		c, err := ssh.Dial("tcp", rl.sshAddr, &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.PublicKeys(k)},
			HostKeyCallback: ssh.FixedHostKey(rl.host.PublicKey()), Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	run := func(c *ssh.Client, cmd string) (string, error) {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		out, err := s.CombinedOutput(cmd)
		return string(out), err
	}
	oc := login(owner)
	out, err := run(oc, "machines")
	var got struct {
		Relay     string `json:"relay"`
		RelayPort int    `json:"relay_port"`
		HostKey   string `json:"host_key"`
		Machines  []struct {
			ID      string `json:"id"`
			MacUser string `json:"mac_user"`
			SSHPort int    `json:"ssh_port"`
			VNCPort int    `json:"vnc_port"`
			Online  bool   `json:"online"`
		} `json:"machines"`
	}
	if err != nil || json.Unmarshal([]byte(out), &got) != nil || len(got.Machines) != 1 || got.Machines[0].ID != "studio" ||
		got.Machines[0].SSHPort != 2222 || got.Machines[0].VNCPort != 5901 || !got.Machines[0].Online ||
		!strings.HasPrefix(got.HostKey, "ssh-ed25519 ") || got.RelayPort == 0 {
		t.Fatalf("machines: %v %s", err, out)
	}
	start := time.Now()
	if _, err := run(oc, "wait 1"); err != nil || time.Since(start) < time.Second {
		t.Fatalf("wait: %v after %v", err, time.Since(start))
	}
	for _, bad := range []string{"wait 0", "wait 61", "wait x", "ls", "", "machines; ls"} {
		if _, err := run(oc, bad); err == nil {
			t.Fatalf("%q was answered", bad)
		}
	}
	if out, err := run(oc, "compute-hosts"); err != nil || !strings.Contains(out, `"relay_user":"agents"`) {
		t.Fatalf("compute-hosts as the owner: %v %s", err, out)
	}
	mc := login(rl.member(owner))
	if _, err := run(mc, "machines"); err != nil {
		t.Fatalf("a member's machines: %v", err)
	}
	if out, err := run(mc, "compute-hosts"); err == nil {
		t.Fatalf("a member read the compute hosts: %s", out)
	}
}
