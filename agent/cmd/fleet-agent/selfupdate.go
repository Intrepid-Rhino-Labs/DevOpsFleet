package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offload"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/update"
)

// installer is the self-updater for the Fleet.app this agent runs from.
func installer(dir string) (*update.Installer, error) {
	cfg, err := config.Load(dir)
	if err != nil {
		return nil, errors.New("this Mac isn't in a fleet")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if real, err := filepath.EvalSymlinks(self); err == nil {
		self = real
	}
	app, _ := update.AppOf(self) // "" outside Fleet.app: check still works, install refuses
	return &update.Installer{Dashboard: cfg.Dashboard, Current: version, App: app, Dir: dir,
		Exec: update.Exec(offload.RunExec(2 * time.Minute))}, nil
}

// updateCmd: `update check` prints whether the relay has a newer Fleet; `update install [--version V]`
// installs it in place of this Fleet.app. Fleet.app's menu runs both.
func updateCmd(dir string, args []string) error {
	in, err := installer(dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	switch {
	case len(args) == 1 && args[0] == "check":
		s, err := in.Check(ctx)
		if err != nil {
			return err
		}
		emit(s)
		return nil
	case len(args) >= 1 && args[0] == "install":
		want := ""
		if len(args) == 3 && args[1] == "--version" {
			want = args[2]
		} else if len(args) != 1 {
			usage()
		}
		said, err := in.Install(ctx, want)
		if err != nil {
			return err
		}
		fmt.Println(said)
		return nil
	}
	usage()
	return nil
}
