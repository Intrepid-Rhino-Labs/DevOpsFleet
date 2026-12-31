// Command fleet-relay is Fleet's relay: Macs tunnel to it over SSH, and people reach their Macs through its
// dashboard. One binary with its state in one folder.
//
//	fleet-relay serve       run the relay (the systemd unit runs this)
//	fleet-relay setup-code  print a one-time code that makes its bearer the owner (or recovers the owner)
//	fleet-relay fterm-page  get the page of Fleet Terminal, a Mac app, from its makers and keep it up to date
//	fleet-relay version
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/adminaccess"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/server"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/ssh"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/endpoints"
	"golang.org/x/oauth2/github"
)

var version = "dev"

// Settings is relay.json, written by the install.
type Settings struct {
	Host string `json:"host"` // the relay's DNS name
	// OldHost is a DNS name the relay had before Host and still answers to, for the Macs, tools and passkeys that know it.
	// RedirectOld sends people who open a page there on to Host.
	OldHost     string `json:"old_host,omitempty"`
	RedirectOld bool   `json:"redirect_old,omitempty"`
	// Only: "terminals" makes this a relay for Fleet Terminal (a Mac app) and nothing else of Fleet.
	Only    string `json:"only,omitempty"`
	SSHAddr string `json:"ssh_addr"` // where Macs tunnel to, e.g. ":22"
	SSHPort int    `json:"ssh_port"` // the port Macs are told; from ssh_addr unless set
	// HTTPS on :443 with Let's Encrypt, and :80 for its challenge and the redirect. Off: Listen, plain HTTP,
	// for a relay behind another TLS proxy or a test.
	HTTPS  bool   `json:"https"`
	Listen string `json:"listen,omitempty"`
	// BehindTLS: with Listen, a TLS proxy on this host serves the relay as https://Host; it is believed
	// for the client's address (X-Forwarded-For), and cookies, passkeys and sockets use https.
	BehindTLS bool   `json:"behind_tls,omitempty"`
	Email     string `json:"acme_email,omitempty"`
	// Static is the dashboard's built files; empty serves the ones built into the binary.
	Static       string `json:"static,omitempty"`
	GitHubID     string `json:"github_client_id,omitempty"`
	GitHubSecret string `json:"github_client_secret,omitempty"`
	// GitHubCallback is where GitHub sends people back: /auth/github/callback unless set. A relay moved
	// from TunnelKit keeps its GitHub app's /oauth2/callback.
	GitHubCallback string `json:"github_callback_path,omitempty"`
	GoogleID       string `json:"google_client_id,omitempty"`
	GoogleSecret   string `json:"google_client_secret,omitempty"`
	// Mail for sign-in links. Without smtp_host, sign-in links aren't offered.
	SMTPHost     string `json:"smtp_host,omitempty"`
	SMTPPort     int    `json:"smtp_port,omitempty"` // 587 unless set; 465 is TLS from the start
	SMTPUser     string `json:"smtp_user,omitempty"`
	SMTPPassword string `json:"smtp_password,omitempty"`
	SMTPFrom     string `json:"smtp_from,omitempty"`
}

func main() {
	log.SetFlags(0)
	data := flag.String("data", "/var/lib/fleet-relay", "the relay's state folder")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: fleet-relay [-data DIR] serve | check | setup-code | import-tunnelkit | fterm-page | firewall apply|show | version")
	}
	flag.Parse()
	dir := store.Dir(*data)
	switch flag.Arg(0) {
	case "serve":
		if err := serve(dir); err != nil {
			log.Fatalf("fleet-relay: %v", err)
		}
	case "setup-code":
		code, err := (&auth.People{Dir: dir}).NewSetupCode()
		if err != nil {
			log.Fatalf("fleet-relay: %v", err)
		}
		fmt.Println(code)
	case "check":
		// What serve needs before it listens, so an install can stop what it replaces only once this passes.
		if err := check(dir); err != nil {
			log.Fatalf("fleet-relay: check: %v", err)
		}
		fmt.Println("fleet-relay: ready to serve")
	case "import-tunnelkit":
		if err := importTunnelKit(dir, tunnelKitPaths); err != nil {
			log.Fatalf("fleet-relay: import: %v", err)
		}
		fmt.Printf("fleet-relay: imported the TunnelKit relay into %s\n", dir)
	case "fterm-page":
		v, changed, err := (&server.Page{Dir: dir}).Update(context.Background())
		if err != nil {
			log.Fatalf("fleet-relay: Fleet Terminal's page: %v", err)
		}
		if changed {
			fmt.Printf("fleet-relay: Fleet Terminal's page is now %s\n", v)
		} else {
			fmt.Printf("fleet-relay: Fleet Terminal's page is %s, the newest\n", v)
		}
	case "firewall":
		if err := firewall(dir, adminaccess.HostConfig, flag.Arg(1)); err != nil {
			log.Fatalf("fleet-relay: firewall: %v", err)
		}
	case "version":
		fmt.Println(version)
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func loadSettings(dir store.Dir) (*Settings, error) {
	s := &Settings{SSHAddr: ":22", HTTPS: true}
	found, err := store.Load(dir.Path("relay.json"), s)
	switch {
	case err != nil:
		return nil, err
	case !found:
		return nil, fmt.Errorf("no %s; the install writes it", dir.Path("relay.json"))
	case s.Host == "":
		return nil, errors.New("relay.json has no host")
	case !s.HTTPS && s.Listen == "":
		return nil, errors.New("relay.json: without https, set listen")
	case s.OldHost != "" && (!dnsName.MatchString(s.OldHost) || s.OldHost == auth.Hostname(s.Host)):
		return nil, errors.New("relay.json: old_host must be another DNS name than host, in lowercase")
	case s.Only != "" && s.Only != machines.ModeTerminals:
		return nil, errors.New(`relay.json: only can be "terminals", or left out`)
	case s.RedirectOld && s.OldHost == "":
		return nil, errors.New("relay.json: redirect_old needs old_host")
	}
	if s.SSHPort == 0 {
		_, p, err := net.SplitHostPort(s.SSHAddr)
		if err != nil {
			return nil, fmt.Errorf("relay.json ssh_addr: %w", err)
		}
		fmt.Sscan(p, &s.SSHPort)
	}
	return s, nil
}

var dnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.[a-z]([a-z0-9-]*[a-z0-9])?$`)

// site is what signing in at host needs, one of the relay's names.
func site(set *Settings, host string) (*auth.Site, error) {
	at := &auth.Site{Host: auth.Hostname(host), Origin: "https://" + host}
	if !set.HTTPS && !set.BehindTLS {
		at.Origin = "http://" + host
	}
	if net.ParseIP(at.Host) == nil {
		var err error
		name := "Fleet"
		if set.Only == machines.ModeTerminals {
			name = "Fleet Terminal"
		}
		if at.WebAuthn, err = webauthn.New(&webauthn.Config{RPID: at.Host, RPDisplayName: name, RPOrigins: []string{at.Origin}}); err != nil {
			return nil, fmt.Errorf("passkeys: %w", err)
		}
	}
	if set.GitHubID != "" && set.GitHubSecret != "" {
		at.GitHub = &oauth2.Config{ClientID: set.GitHubID, ClientSecret: set.GitHubSecret, Endpoint: github.Endpoint,
			RedirectURL: at.Origin + "/auth/github/callback"}
		if set.GitHubCallback == "/oauth2/callback" {
			at.GitHub.RedirectURL = at.Origin + set.GitHubCallback
		}
	}
	if set.GoogleID != "" && set.GoogleSecret != "" {
		at.Google = &oauth2.Config{ClientID: set.GoogleID, ClientSecret: set.GoogleSecret, Endpoint: endpoints.Google,
			Scopes: []string{"openid", "email"}, RedirectURL: at.Origin + "/auth/google/callback"}
	}
	return at, nil
}

// hostKey loads the SSH host key, creating it on first start. A relay moved from TunnelKit is given the
// host's own key, so its Macs, which pin it, carry on.
func hostKey(dir store.Dir) (ssh.Signer, error) {
	path := dir.Path("ssh_host_ed25519_key")
	if b, err := os.ReadFile(path); err == nil {
		return ssh.ParsePrivateKey(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "fleet-relay")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func readText(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

func serve(dir store.Dir) error {
	if err := os.MkdirAll(string(dir), 0o700); err != nil {
		return err
	}
	set, err := loadSettings(dir)
	if err != nil {
		return err
	}
	key, err := hostKey(dir)
	if err != nil {
		return fmt.Errorf("host key: %w", err)
	}
	static, err := staticFiles(set.Static)
	if err != nil {
		return err
	}
	public := set.HTTPS || set.BehindTLS // browsers reach it over https
	own, err := site(set, set.Host)
	if err != nil {
		return err
	}
	if own.WebAuthn == nil {
		log.Printf("fleet-relay: %s is an IP address, so passkeys are off; give the relay a DNS name for them", own.Host)
	}
	people := &auth.People{Dir: dir}
	svc := &auth.Service{People: people, WebAuthn: own.WebAuthn, GitHub: own.GitHub, Google: own.Google, Secure: public,
		Origin: own.Origin, Version: version, Only: set.Only}
	names := []string{set.Host}
	if set.OldHost != "" {
		if svc.Old, err = site(set, set.OldHost); err != nil {
			return err
		}
		names = append(names, set.OldHost)
	}
	if set.SMTPHost != "" {
		port := set.SMTPPort
		if port == 0 {
			port = 587
		}
		if auth.CleanEmail(set.SMTPFrom) == "" {
			return errors.New("relay.json: smtp_from must be a bare email address")
		}
		svc.Mail = &auth.SMTP{Host: set.SMTPHost, Port: port, User: set.SMTPUser, Password: set.SMTPPassword, From: set.SMTPFrom}
	}
	s := &server.Server{Dir: dir, Host: set.Host, OldHost: set.OldHost, RedirectOld: set.RedirectOld, OnlyTerminals: set.Only == machines.ModeTerminals, SSHPort: set.SSHPort,
		HostKey:     strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey()))),
		AdminPubkey: readText(dir.Path("admin_pubkey")), People: people, Auth: svc,
		AdminKeys: &server.AdminKeys{Dir: dir}, Updates: &server.Updates{Dir: dir}, Vaults: &server.Vaults{Dir: dir}, Slots: &server.Slots{Dir: dir}, Offload: &server.Offload{Dir: dir}, Static: static, Plain: !public,
		BehindProxy: set.BehindTLS && !set.HTTPS}
	s.Registry = &machines.Registry{Dir: dir, OnlyTerminals: s.OnlyTerminals, AgentsKeySet: func() bool { return compute(dir) != "" }}
	ms, err := s.Registry.Active()
	if err != nil {
		return fmt.Errorf("machines: %w", err)
	}
	if err := fits(set, ms); err != nil {
		return err
	}
	// Who may reach this host's own SSH, when root has handed the relay that list.
	if host, found, err := adminaccess.LoadHost(adminaccess.HostConfig); err != nil {
		log.Printf("fleet-relay: admin access off: %v", err)
	} else if found {
		s.AdminAccess = &adminaccess.Store{Dir: dir, Host: host}
		go func() {
			for range time.Tick(10 * time.Minute) {
				if err := s.AdminAccess.Prune(); err != nil {
					log.Printf("fleet-relay: admin access: %v", err)
				}
			}
		}()
	}
	s.Gateway = &sshgw.Gateway{HostKey: key, Authorize: s.Authorize, Allowed: s.StreamAllowed, Logf: log.Printf}
	if err := s.AssignOwners(); err != nil {
		log.Printf("fleet-relay: giving Macs their owners: %v", err)
	}
	svc.Removing = s.Registry.RemovePerson
	svc.Removed = func(id string) {
		if err := s.AdminKeys.RemovePerson(id); err != nil {
			log.Printf("fleet-relay: removing %s's keys: %v", id, err)
		}
		s.Gateway.Recheck()
	}
	// State the relay doesn't write itself (a restore, the CLI in its phase) is picked up within a minute.
	go func() {
		for range time.Tick(time.Minute) {
			s.Gateway.Recheck()
		}
	}()

	if !s.OnlyTerminals {
		go s.RunRefresh(context.Background()) // leases and offload requests end unprompted
	}

	go (&server.Page{Dir: dir}).Keep(context.Background(), log.Printf)

	sshLn, err := net.Listen("tcp", set.SSHAddr)
	if err != nil {
		return fmt.Errorf("ssh: %w", err)
	}
	errs := make(chan error, 3)
	go func() { errs <- fmt.Errorf("ssh: %w", s.Gateway.Serve(sshLn)) }()

	h := s.Handler()
	var servers []*http.Server
	if set.HTTPS {
		m := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(names...),
			Cache: autocert.DirCache(dir.Path("acme")), Email: set.Email}
		tlsSrv := &http.Server{Addr: ":443", Handler: h, ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{GetCertificate: m.GetCertificate, MinVersion: tls.VersionTLS12,
				NextProtos: []string{"h2", "http/1.1", "acme-tls/1"}}}
		plain := &http.Server{Addr: ":80", Handler: m.HTTPHandler(nil), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, tlsSrv, plain)
		go func() { errs <- tlsSrv.ListenAndServeTLS("", "") }()
		go func() { errs <- plain.ListenAndServe() }()
	} else {
		srv := &http.Server{Addr: set.Listen, Handler: h, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)
		go func() { errs <- srv.ListenAndServe() }()
	}
	log.Printf("fleet-relay %s: %s, SSH on %s", version, own.Origin, set.SSHAddr)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err = <-errs:
	case sig := <-stop:
		log.Printf("fleet-relay: %v; stopping", sig)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		srv.Shutdown(ctx)
	}
	s.Gateway.Close()
	return err
}

func compute(dir store.Dir) string {
	var c server.Compute
	store.Load(filepath.Join(string(dir), "compute.json"), &c)
	return c.AgentsPubkey
}

// fits: a relay that had whole Macs doesn't become one for Fleet Terminal only. They would be in its list and unreachable.
func fits(set *Settings, ms []*machines.Machine) error {
	for _, m := range ms {
		if set.Only == machines.ModeTerminals && m.ModeOf() != machines.ModeTerminals {
			return fmt.Errorf("relay.json says only terminals, but %s joined this relay with more than that", m.ID)
		}
	}
	return nil
}

// check loads what serve needs: the settings, the host key, the people and the registry.
func check(dir store.Dir) error {
	set, err := loadSettings(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(dir.Path("ssh_host_ed25519_key")); err == nil {
		if _, err := hostKey(dir); err != nil {
			return fmt.Errorf("host key: %w", err)
		}
	}
	if _, err := (&auth.People{Dir: dir}).List(); err != nil {
		return fmt.Errorf("people: %w", err)
	}
	ms, err := (&machines.Registry{Dir: dir}).Active()
	if err != nil {
		return fmt.Errorf("machines: %w", err)
	}
	if err := fits(set, ms); err != nil {
		return err
	}
	if set.SMTPHost != "" && auth.CleanEmail(set.SMTPFrom) == "" {
		return errors.New("relay.json: smtp_from must be a bare email address")
	}
	return nil
}
