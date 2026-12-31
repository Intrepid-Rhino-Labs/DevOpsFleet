// fleet-agent: keeps this Mac in the fleet. Runs under launchd (installed by the Fleet app).
//
//	fleet-agent run [--log] [--tied]      keep the tunnel up and serve terminals, status, display
//	                                      (--log: write to ~/Library/Logs/Fleet/agent.log; --tied: end
//	                                      when stdin closes, so with the program that started it)
//	fleet-agent enroll --relay URL [--allow-admin] [--mode native|container|both|terminals]
//	                   [--vm-cpus N --vm-memory GiB --vm-disk GiB]
//	                                      ask to join; prints JSON lines (code, waiting, approved...)
//	fleet-agent compute pause|resume      stop the container VM, or let it run again
//	fleet-agent slots get                 the owner's slot offer settings (JSON, {} for none)
//	fleet-agent slots set < offer.json    check and save them; the running agent reads them within 15 s
//	fleet-agent slots pause|resume        lend no slot (leases end with notice), or lend again
//	fleet-agent slots drain               is the pause drained: has the relay seen every lease end? (JSON)
//	fleet-agent slots boundary            is the slot network wall in force, and what installs it (JSON)
//	fleet-agent slots prepare             install the pinned Lima the wall is made from
//	fleet-agent offload own-user on|off   run offloaded jobs as a macOS user of their own, or as you again
//	fleet-agent offload own-user status   which of the two it is
//	fleet-agent check                     are Remote Login and Screen Sharing on? (JSON)
//	fleet-agent state                     the running agent's last reported state (JSON)
//	fleet-agent leave                     forget this Mac's key and fleet config, delete the VMs
//	fleet-agent version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/compute"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/awake"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/display"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/enroll"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offers"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offload"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/status"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/update"
)

var version = "dev"

func main() {
	log.SetFlags(log.LstdFlags)
	if filepath.Base(os.Args[0]) == "ssh" { // Lima's ssh for the slot VMs, through their shim
		if err := compute.SSHShim(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "fleet-agent as ssh:", err)
			os.Exit(255)
		}
	}
	if len(os.Args) < 2 {
		usage()
	}
	dir := config.Dir()
	var err error
	switch os.Args[1] {
	case "run":
		if slices.Contains(os.Args[2:], "--log") {
			logToFile() // set by the app's launchd plist; from a terminal, logs stay on stderr
		}
		if slices.Contains(os.Args[2:], "--tied") {
			go func() {
				io.Copy(io.Discard, os.Stdin)
				syscall.Kill(os.Getpid(), syscall.SIGTERM) // the way launchd ends it
			}()
		}
		err = run(dir)
	case "enroll":
		err = enrollCmd(dir, os.Args[2:])
	case "check":
		emit(check())
	case "state":
		var b []byte
		b, err = os.ReadFile(filepath.Join(dir, "state.json"))
		if err == nil {
			os.Stdout.Write(b)
		}
	case "leave":
		err = leave(dir)
	case "compute":
		err = computeCmd(dir, os.Args[2:])
	case "slots":
		err = slotsCmd(dir, os.Args[2:])
	case "probe": // as the slot network wall's probe, a setgid copy of fleet-agent
		if len(os.Args) != 4 {
			usage()
		}
		err = compute.Probe(os.Args[2], os.Args[3])
	case "slot-watchdog": // started by the agent for each slot VM, in a session of its own
		if len(os.Args) != 5 {
			usage()
		}
		err = compute.Watch(context.Background(), os.Args[2], os.Args[3], os.Args[4], compute.WatchdogAfter)
	case "offload":
		err = offloadCmd(dir, os.Args[2:])
	case "setup-gate":
		// Claude starts this during offload setup. It only passes calls to the agent, which decides.
		os.Exit(setupGate(os.Args[2:]))
	case "update":
		err = updateCmd(dir, os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fleet-agent:", err)
		os.Exit(1)
	}
}

// logToFile: under launchd (started by the Fleet app) there is no terminal, so log to
// ~/Library/Logs/Fleet. (XPC_SERVICE_NAME can't tell: ordinary shells set it to "0".)
func logToFile() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	dir := filepath.Join(home, "Library", "Logs", "Fleet")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	path := filepath.Join(dir, "agent.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > 5<<20 {
		_ = os.Rename(path, path+".1")
	}
	if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fleet-agent run | enroll --relay URL [--allow-admin] [--mode M] | check | state | compute pause|resume | slots get|set|pause|resume|drain|boundary|prepare | offload status|stop|own-user on|off|status | update check|install [--version V] | leave | version")
	os.Exit(2)
}

func emit(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

// AgentState is written for the menu bar app.
type AgentState struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Dashboard string    `json:"dashboard"`
	Connected bool      `json:"connected"`
	Since     time.Time `json:"since"`
	Error     string    `json:"error,omitempty"`
	Sessions  int       `json:"sessions"`
	Updated   time.Time `json:"updated"`
	Version   string    `json:"version"`
	Mode      string    `json:"mode"`
	Compute   any       `json:"compute,omitempty"` // the VM's status, in container modes
	Offer     any       `json:"offer,omitempty"`   // the slots lent now, when the owner offers any
	Leases    any       `json:"leases"`            // the leases on this Mac
	// SlotsDrainedAt is when, with slots paused, the relay had seen every lease end.
	SlotsDrainedAt *time.Time `json:"slots_drained_at,omitempty"`
	// UpdateWaiting says why a newer installed agent hasn't started yet.
	UpdateWaiting string `json:"update_waiting,omitempty"`
}

func run(dir string) error {
	cfg, err := config.Load(dir)
	if err != nil {
		return err
	}
	signer, _, err := enroll.EnsureKey(config.KeyPath(dir))
	if err != nil {
		return err
	}
	if cfg.OnlyTerminals() {
		return runTerminals(dir, cfg, signer)
	}
	if err := awake.Hold(); err != nil {
		log.Print(err)
	}
	sampler := &status.Sampler{}
	go sampler.Run(5 * time.Second)
	disp := display.NewControl(display.CoreGraphics)
	go func() {
		for range time.Tick(5 * time.Second) {
			if disp.Changed() {
				disp.IdleCheck(display.ScreenShareActive(), time.Now())
			}
		}
	}()
	srv := term.NewServer()
	srv.System = sampler.Current
	srv.Display = disp
	if cfg.HasVM() {
		vm := &compute.VM{Dir: dir, Spec: *cfg.Compute}
		go vm.Run(context.Background()) // stops with the process; the VM itself keeps running
		tunnel.DialVMSSH = vm.DialSSH
		srv.Compute = vm.Current
	}
	var web http.Handler = srv
	if !cfg.HasScreen() {
		web = term.StatusOnly(srv) // container only: no terminals or display control on this Mac
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// An updated Fleet.app ends this agent once it's idle; launchd starts the new one.
	ctx, restart := context.WithCancel(ctx)
	defer restart()

	// Leases of the slot VMs that exist are held before the relay is asked, so a restarted agent
	// reports them and the relay doesn't end them as gone.
	agentPath, err := os.Executable()
	if err != nil {
		return err
	}
	wall := compute.Boundary{Dir: compute.BoundaryDir}
	slotVMs := &compute.SlotVMs{Dir: dir, Agent: agentPath, Guard: wall}
	keeper := &slots.Keeper{VMs: slotVMs, Leases: slots.NewTracker(), Guard: wall.Check}
	if err := keeper.Recover(ctx); err != nil {
		log.Printf("slots: finding slot VMs: %v", err)
	}
	if err := slotVMs.DeleteUnfinishedBases(ctx); err != nil {
		log.Printf("slots: deleting unfinished macOS bases: %v", err)
	}

	client := &http.Client{Timeout: 20 * time.Second}
	lending := &slots.Loop{
		Owner: func() (*config.Offer, bool, error) {
			c, err := config.Load(dir)
			if err != nil {
				return nil, false, err
			}
			return c.Offer, slots.Paused(dir), nil
		},
		Facts: offers.Read,
		Fetch: func(ctx context.Context) (slots.Listing, error) {
			return slots.Fetch(ctx, client, cfg.Dashboard, cfg.AgentKey)
		},
		Leases: keeper.Leases,
		Now:    time.Now,
		Guard:  wall.Check,
	}
	srv.Offer = func() any { return lending.Offer() }
	srv.Leases = func() any { return lending.Leases.Reports() }
	srv.Version = version
	if home, err := os.UserHomeDir(); err == nil {
		if cfg.HasScreen() {
			srv.Fterm = &term.Fterm{Sock: filepath.Join(home, term.FtermSock)}
		}
		srv.OffloadStale = func() bool { return offload.Stale(home) }
		srv.OffloadOther = func() bool { return offload.Other(home) }
		srv.OffloadShared = func() bool { return offload.CanShare(home, cfg.ID) }
		srv.OffloadNoReview = true
		srv.OffloadJobs = cachedJobs(home, 5*time.Second)
		srv.Jobs = func() any { return jobHistory(home) }
		if me, err := user.Current(); err == nil {
			accounts := &offload.Accounts{Home: home, User: me.Username,
				Find: func(ctx context.Context) (offload.Claude, error) { return offload.FindClaude(ctx, home) }}
			srv.ClaudeAccounts = func() any { return accounts.List(context.Background()) }
		}
	}
	var updateWaiting, updateInstalled atomic.Value // why a newer installed Fleet hasn't started yet; its version
	updateWaiting.Store("")
	updateInstalled.Store("")
	poll := &update.Poll{Relay: update.HTTPRelay{Dashboard: cfg.Dashboard, AgentKey: cfg.AgentKey, Header: term.AgentKeyHeader, Client: client},
		Current: version, Log: log.Printf,
		Install: func(ctx context.Context, v string) (string, error) {
			in, err := installer(dir)
			if err != nil {
				return "", err
			}
			return in.Install(ctx, v)
		}}
	go poll.Run(ctx, time.Minute)
	go lending.Run(ctx, 15*time.Second)
	go keeper.Run(ctx, 5*time.Second)
	go tunnel.RunSlots(ctx, cfg, signer, func() []tunnel.SlotPort {
		var out []tunnel.SlotPort
		for _, c := range keeper.Leases.Carried() {
			out = append(out, tunnel.SlotPort{Lease: c.ID, Port: c.Port, Dial: func() (net.Conn, error) { return slotVMs.Dial(c.ID, c.HostKey) }})
		}
		return out
	})

	var inSetup atomic.Bool // this Mac is part of an offload run
	if cfg.HasScreen() {    // container-only Macs can't be in a pair
		setup, err := offloadSetup(dir, cfg, agentPath, &inSetup)
		if err != nil {
			log.Printf("offload setup: %v", err)
		} else {
			go setup.Run(ctx)
			// The ports this Mac's offload asks for as a leader, passed to the relay and answered back.
			if r, ok := setup.Phases.(*offload.Runner); ok {
				if ask, ok := setup.Relay.(offload.AskRelay); ok {
					go offload.WatchAsks(ctx, r.Home, ask, 3*time.Second, log.Printf)
				}
			}
		}
	}

	srv.Update = func() any {
		u := map[string]any{"waiting": updateWaiting.Load().(string), "last": poll.Last()}
		if v := updateInstalled.Load().(string); v != "" {
			u["installed"] = v
			u["blocked_by"] = blockers(len(srv.Sessions()), keeper.Leases.Holding(), inSetup.Load())
		}
		return u
	}

	state := &stateFile{
		path: filepath.Join(dir, "state.json"),
		st:   AgentState{ID: cfg.ID, Label: cfg.Label, Dashboard: cfg.Dashboard, Version: version, Mode: cfg.Mode},
		live: func(st *AgentState) {
			st.Sessions = len(srv.Sessions())
			if srv.Compute != nil {
				st.Compute = srv.Compute()
			}
			st.Offer, st.Leases, st.SlotsDrainedAt = lending.Offer(), lending.Leases.Reports(), lending.DrainedAt()
		},
	}
	go func() {
		for range time.Tick(5 * time.Second) {
			state.save(nil)
		}
	}()
	go func() {
		w := &updateWatch{
			Path: agentPath, Every: 15 * time.Second, Works: runVersion, Log: log.Printf,
			Busy: func() string { return busyReason(len(srv.Sessions()), keeper.Leases.Holding(), inSetup.Load()) },
			Waiting: func(why string) {
				updateWaiting.Store(why)
				state.save(func(st *AgentState) { st.UpdateWaiting = why })
			},
			Installed: func(v string) { updateInstalled.Store(v) },
		}
		if w.Run(ctx) {
			restart()
		}
	}()
	log.Printf("fleet-agent %s: %s via %s (ports %d/%d/%d)", version, cfg.ID, cfg.Relay.Host, cfg.Ports.SSH, cfg.Ports.Web, cfg.Ports.VNC)
	tunnel.Run(ctx, cfg, signer, term.RequireAgentKey(cfg.AgentKey, web), func(s tunnel.State) {
		state.save(func(st *AgentState) { st.Connected, st.Since, st.Error = s.Connected, s.Since, s.Error })
	})
	srv.HangUpAll()
	state.save(func(st *AgentState) { st.Connected = false })
	return nil
}

// offloadSetup follows the relay's offload setup tasks for this Mac. Nothing that was going on before the
// agent started carries over: the relay ends a run whose agent restarted.
func offloadSetup(dir string, cfg *config.Config, agentPath string, inSetup *atomic.Bool) (*offload.Driver, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	me, err := user.Current()
	if err != nil {
		return nil, err
	}
	client, err := offload.NewClient(cfg.Dashboard, cfg.AgentKey)
	if err != nil {
		return nil, err
	}
	client.Limits = &offload.Limits{Home: home, Log: log.Printf}
	if err := offload.SaveStatus(dir, offload.SetupStatus{}); err != nil {
		return nil, err
	}
	if ended, err := offload.EndLeftoverClaude(dir); err != nil {
		log.Printf("offload setup: ending the Claude an earlier agent left: %v", err)
	} else if ended {
		log.Printf("offload setup: ended the Claude an earlier agent left running")
	}
	const jobLimit = 10 * time.Minute
	runner := &offload.Runner{
		Home: home, User: me.Username, Agent: agentPath, Model: offloadModel,
		Relay:        func(run string) offload.Calls { return offload.Run{Client: client, ID: run} },
		Instructions: offload.Instructions,
		Find:         func(ctx context.Context) (offload.Claude, error) { return offload.FindClaude(ctx, home) },
		Install: func(ctx context.Context) (offload.Claude, error) {
			return offload.InstallClaude(ctx, home, offload.Chip(ctx), offload.HTTPGet(30*time.Minute))
		},
		HostKey: func(ctx context.Context) (string, error) { return offload.HostKey(ctx, "127.0.0.1:22") },
		Checks: &offload.Checks{Home: home, RelayHost: cfg.Relay.Host, RelayHostKey: cfg.Relay.HostKey,
			Exec: offload.RunExec(jobLimit + 5*time.Minute), JobLimit: jobLimit},
		Bundle:   offloadBundle(agentPath),
		Leftover: offload.LeftoverPath(dir),
		Current:  func(ctx context.Context) (*offload.Task, error) { _, t, err := client.Task(ctx); return t, err },
		Poll:     2 * time.Second, Wait: 15 * time.Minute,
	}
	return &offload.Driver{
		Relay: client, Phases: runner, Poll: 10 * time.Second, Lost: time.Minute, Log: log.Printf,
		Stopped: offload.StoppedHere(dir),
		Show: func(s offload.SetupStatus) {
			inSetup.Store(s.Run != "")
			if err := offload.SaveStatus(dir, s); err != nil {
				log.Printf("offload setup: saving what it's doing: %v", err)
			}
		},
	}, nil
}

// offloadModel is the model setup's Claude uses.
const offloadModel = "claude-sonnet-5-5"

// stateFile is state.json's one writer. The timer and the tunnel's callback both save through it,
// one at a time, so neither sees the other's half-made state.
type stateFile struct {
	mu   sync.Mutex
	path string
	st   AgentState
	live func(*AgentState) // fills in the parts read afresh at each save
}

// save applies change, when given, refreshes the live parts and writes the file.
func (f *stateFile) save(change func(*AgentState)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if change != nil {
		change(&f.st)
	}
	f.live(&f.st)
	f.st.Updated = time.Now()
	_ = config.WriteFileAtomic(f.path, f.st, 0o600)
}

func enrollCmd(dir string, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	relay := fs.String("relay", "", "fleet URL, e.g. https://fleet.example.com")
	allowAdmin := fs.Bool("allow-admin", false, "let the fleet admin key log in over SSH")
	mode := fs.String("mode", config.ModeNative, "native (terminal and screen), container (runs agents' containers in a VM), both, or terminals (Fleet Terminal's only)")
	vmCPUs := fs.Int("vm-cpus", 0, "container mode: VM CPUs (default 4)")
	vmMemory := fs.Int("vm-memory", 0, "container mode: VM memory in GiB (default 8)")
	vmDisk := fs.Int("vm-disk", 0, "container mode: VM disk in GiB (default 60)")
	_ = fs.Parse(args)
	if *relay == "" {
		return errors.New("--relay is required")
	}
	if *mode != config.ModeNative && *mode != config.ModeContainer && *mode != config.ModeBoth && *mode != config.ModeTerminals {
		return fmt.Errorf("--mode must be native, container, both or terminals")
	}
	if *mode == config.ModeTerminals && *allowAdmin {
		return errors.New("--allow-admin is for a Mac that offers its own SSH")
	}
	if _, err := config.Load(dir); err == nil {
		return errors.New("this Mac is already in a fleet; run 'fleet-agent leave' first")
	}
	_, pub, err := enroll.EnsureKey(config.KeyPath(dir))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()

	req := enroll.ThisMac(pub)
	req.Mode = *mode
	started, err := enroll.Start(ctx, *relay, req)
	if err != nil {
		emit(map[string]string{"event": "error", "message": err.Error()})
		return err
	}
	emit(map[string]string{"event": "code", "pairing_code": started.PairingCode})
	res, err := enroll.Wait(ctx, *relay, started, func() { emit(map[string]string{"event": "waiting"}) })
	if err != nil {
		emit(map[string]string{"event": "error", "message": err.Error()})
		return err
	}
	if res.Status != "approved" {
		emit(map[string]string{"event": "rejected"})
		return errors.New("the request was rejected")
	}
	if !res.Agrees(*mode) {
		err := errors.New("the relay added this Mac in another mode than it asked for")
		emit(map[string]string{"event": "error", "message": err.Error()})
		return err
	}
	if res.Compute != nil { // the VM's size is the Mac owner's choice, not the relay's
		res.Compute.CPUs, res.Compute.MemoryGiB, res.Compute.DiskGiB = *vmCPUs, *vmMemory, *vmDisk
	}
	cfg, err := enroll.Apply(dir, res)
	if err != nil {
		emit(map[string]string{"event": "error", "message": err.Error()})
		return err
	}
	if *allowAdmin && res.AdminPubkey != "" {
		if err := enroll.AllowAdmin(res.AdminPubkey); err != nil {
			emit(map[string]string{"event": "warning", "message": "admin key not added: " + err.Error()})
		}
	}
	emit(map[string]any{"event": "approved", "id": cfg.ID, "label": cfg.Label, "dashboard": cfg.Dashboard})
	return nil
}

type checkResult struct {
	RemoteLogin   bool `json:"remote_login"`
	ScreenSharing bool `json:"screen_sharing"`
}

func check() checkResult {
	return checkResult{RemoteLogin: banner("127.0.0.1:22", "SSH-"), ScreenSharing: banner("127.0.0.1:5900", "RFB")}
}

func banner(addr, prefix string) bool {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.HasPrefix(line, prefix)
}

func computeCmd(dir string, args []string) error {
	cfg, err := config.Load(dir)
	if err != nil {
		return err
	}
	if !cfg.HasVM() {
		return errors.New("this Mac isn't in container mode")
	}
	switch strings.Join(args, " ") {
	case "pause":
		return (&compute.VM{Dir: dir}).Stop(context.Background())
	case "resume":
		return compute.Resume(dir) // the running agent starts the VM within a minute
	}
	return errors.New("usage: fleet-agent compute pause|resume")
}

func slotsCmd(dir string, args []string) error {
	switch strings.Join(args, " ") {
	case "get":
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		if cfg.Offer == nil {
			fmt.Println("{}")
			return nil
		}
		emit(cfg.Offer)
		return nil
	case "set":
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		offer, err := slots.ReadOffer(os.Stdin)
		if err != nil {
			return err
		}
		cfg.Offer = offer
		return config.Save(dir, cfg)
	case "boundary":
		// What Fleet.app needs to show the wall and install it: the Lima to copy, and its version.
		st := map[string]any{"in_force": true, "lima": filepath.Join(dir, "lima"), "version": compute.LimaVersion}
		if err := (compute.Boundary{Dir: compute.BoundaryDir}).Check(context.Background()); err != nil {
			st["in_force"], st["why"] = false, err.Error()
		}
		emit(st)
		return nil
	case "prepare":
		return compute.InstallLima(context.Background(), dir)
	case "pause":
		return slots.SetPaused(dir, true)
	case "resume":
		return slots.SetPaused(dir, false)
	case "drain":
		var st AgentState
		if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
			_ = json.Unmarshal(b, &st) // no state yet: not drained
		}
		emit(slots.DrainOf(dir, st.SlotsDrainedAt))
		return nil
	}
	return errors.New("usage: fleet-agent slots get | set < offer.json | pause | resume | drain | boundary | prepare")
}

// offloadCmd is how Fleet.app shows offload setup and stops it. Stop works on this Mac alone.
func offloadCmd(dir string, args []string) error {
	switch {
	case len(args) == 1 && args[0] == "status":
		emit(offload.ReadStatus(dir))
		return nil
	case len(args) == 1 && args[0] == "stop":
		run, err := offload.StopRun(dir)
		if err != nil {
			return err
		}
		emit(map[string]string{"stopped": run})
		return nil
	case len(args) == 2 && args[0] == "own-user":
		return ownUserCmd(dir, args[1])
	}
	return errors.New("usage: fleet-agent offload status | stop | own-user on | off | status")
}

// ownUserCmd is run by this Mac's owner, in a terminal: whether offloaded jobs run as a macOS user of their own.
func ownUserCmd(dir, what string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	me, err := user.Current()
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	tty, err := os.Open("/dev/tty") // where sudo asks
	if err == nil {
		tty.Close()
	}
	s := &offload.OwnUserSwitch{Home: home, User: me.Username, Dir: dir, Bundle: offloadBundle(self), Terminal: err == nil,
		Out: os.Stdout, Exec: offload.RunExec(time.Minute),
		Run: func(argv []string) int {
			c := exec.Command(argv[0], argv[1:]...)
			c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
			_ = c.Run()
			return c.ProcessState.ExitCode() // -1 if it didn't start
		}}
	switch what {
	case "on":
		return s.On(context.Background())
	case "off":
		return s.Off(context.Background())
	case "status":
		fmt.Println(s.Status())
		return nil
	}
	return errors.New("usage: fleet-agent offload own-user on | off | status")
}

// offloadBundle is Fleet.app's own copy of offload: the agent is Contents/MacOS/fleet-agent.
func offloadBundle(agentPath string) string {
	return filepath.Join(filepath.Dir(filepath.Dir(agentPath)), "Resources", "offload")
}

func leave(dir string) error {
	if cfg, err := config.Load(dir); err == nil && cfg.HasVM() {
		if err := (&compute.VM{Dir: dir}).Delete(context.Background()); err != nil {
			return fmt.Errorf("deleting the container VM: %w", err)
		}
	}
	if err := deleteSlotVMs(dir); err != nil {
		return fmt.Errorf("deleting slot VMs: %w", err)
	}
	os.Remove(filepath.Join(dir, "compute-paused"))
	os.Remove(slots.PausedPath(dir))
	for _, f := range []string{"config.json", "tunnel_ed25519", "state.json"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// deleteSlotVMs removes every slot VM and macOS base on this Mac, disks and all.
func deleteSlotVMs(dir string) error {
	vms := &compute.SlotVMs{Dir: dir}
	ctx := context.Background()
	have, err := vms.List(ctx)
	if err != nil {
		return err
	}
	for id := range have {
		if err := vms.Delete(ctx, id); err != nil {
			return err
		}
	}
	return vms.DeleteBases(ctx)
}

func setupGate(args []string) int {
	seconds := 0
	if len(args) == 2 {
		seconds, _ = strconv.Atoi(args[1])
	}
	if seconds < 1 || seconds > 3600 {
		fmt.Fprintln(os.Stderr, "usage: fleet-agent setup-gate <socket> <seconds>")
		return 2
	}
	if err := offload.ServeMCP(os.Stdin, os.Stdout, offload.Dial(args[0], time.Duration(seconds)*time.Second)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// cachedJobs reads this Mac's running offload jobs at most once every ttl, however often /status is asked.
func cachedJobs(home string, ttl time.Duration) func() any {
	var mu sync.Mutex
	var at time.Time
	jobs := []offload.Job{}
	return func() any {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) >= ttl {
			jobs, at = offload.RunningJobs(home), time.Now()
			if jobs == nil {
				jobs = []offload.Job{}
			}
		}
		return jobs
	}
}

// jobHistory is /jobs: the offload jobs running here and the ones that ended, as lists even when empty.
func jobHistory(home string) map[string][]offload.Job {
	out := map[string][]offload.Job{"running": offload.RunningJobs(home), "recent": offload.RecentJobs(home, 200)}
	for k, v := range out {
		if v == nil {
			out[k] = []offload.Job{}
		}
	}
	return out
}
