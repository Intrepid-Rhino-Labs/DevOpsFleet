package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/status"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// runTerminals is the whole agent of a Mac that shares only Fleet Terminal. It has none of run's other parts, rather
// than each of them turned off: no shell, screen, slots, offload or updates, and the Mac may go to sleep.
func runTerminals(dir string, cfg *config.Config, signer ssh.Signer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	sampler := &status.Sampler{}
	go sampler.Run(5 * time.Second)
	state := &stateFile{path: filepath.Join(dir, "state.json"), live: func(*AgentState) {},
		st: AgentState{ID: cfg.ID, Label: cfg.Label, Dashboard: cfg.Dashboard, Version: version, Mode: cfg.Mode}}
	go func() {
		for range time.Tick(5 * time.Second) {
			state.save(nil)
		}
	}()
	log.Printf("fleet-agent %s: %s via %s, Fleet Terminal only", version, cfg.ID, cfg.Relay.Host)
	tunnel.Run(ctx, cfg, signer, term.RequireAgentKey(cfg.AgentKey, terminalsHandler(home, sampler.Current)), func(s tunnel.State) {
		state.save(func(st *AgentState) { st.Connected, st.Since, st.Error = s.Connected, s.Since, s.Error })
	})
	state.save(func(st *AgentState) { st.Connected = false })
	return nil
}

func terminalsHandler(home string, system func() any) http.Handler {
	srv := term.NewServer()
	srv.System, srv.Version = system, version
	sock := os.Getenv(term.FtermSockEnv)
	if sock == "" {
		sock = filepath.Join(home, term.FtermSock)
	}
	srv.Fterm = &term.Fterm{Sock: sock}
	return term.FtermOnly(srv)
}
