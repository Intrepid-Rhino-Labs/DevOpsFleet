package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/adminaccess"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// runNft loads a script into nftables in one transaction; tests stand in for it.
var runNft = func(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = bytes.NewBufferString(script)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// firewall is `fleet-relay firewall apply|show`, run as root by fleet-relay-firewall.service: the host's
// own SSH allowed from root's addresses and the web app's, and dropped from everywhere else.
func firewall(dir store.Dir, hostConfig, what string) error {
	host, found, err := adminaccess.LoadHost(hostConfig)
	if err != nil {
		return err
	}
	if !found {
		fmt.Printf("fleet-relay: no %s, so no firewall to manage\n", hostConfig)
		return nil
	}
	script, err := adminaccess.ApplyScript(host, dir, time.Now())
	if err != nil {
		return err
	}
	switch what {
	case "show":
		fmt.Print(script)
		return nil
	case "apply":
		return runNft(script)
	}
	return fmt.Errorf("firewall %q: apply or show", what)
}
