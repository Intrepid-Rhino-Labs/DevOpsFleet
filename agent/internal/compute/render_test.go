package compute

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
)

const agentsKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"

func TestRenderConfig(t *testing.T) {
	y, err := RenderConfig(config.Compute{AgentsPubkey: agentsKey, CPUs: 2})
	if err != nil {
		t.Fatal(err)
	}
	s := string(y)
	for _, want := range []string{
		"mounts: []", "cpus: 2", `memory: "8GiB"`, `disk: "60GiB"`, "loadDotSSHPubKeys: false",
		"ignore: true", "Before=docker.service",
		"iptables -A FLEET-BOXES -p tcp -d 192.168.5.2 --dport 17700 -j RETURN",
		"iptables -A FLEET-BOXES -d 192.168.0.0/16 -j DROP", "iptables -A FLEET-BOXES -d 100.64.0.0/10 -j DROP",
		"printf '%s\\n' '" + agentsKey + "' > /home/fleet/.ssh/authorized_keys",
		`usermod -aG docker "{{.User}}"`, "AllowTcpForwarding no", "PerSourcePenaltyExemptList 127.0.0.1/32,::1/128,192.168.5.2/32", `cp -p "$keep"/ssh_host_* /etc/ssh/`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %q", want)
		}
	}
	// The API exception comes before the drops, or 192.168.0.0/16 would swallow it.
	if strings.Index(s, "--dport 17700") > strings.Index(s, "-d 192.168.0.0/16 -j DROP") {
		t.Error("API exception after the private-range drops")
	}
	if strings.Contains(s, "template:_default/mounts") {
		t.Error("the default mounts template would share the home folder")
	}
}

func TestRenderRejectsBadInput(t *testing.T) {
	for _, c := range []config.Compute{
		{AgentsPubkey: ""},
		{AgentsPubkey: agentsKey + "' ; rm -rf / ; '"},
		{AgentsPubkey: "ssh-rsa AAAAB3"},
		{AgentsPubkey: agentsKey, CPUs: 500},
		{AgentsPubkey: agentsKey, DiskGiB: 5},
	} {
		if _, err := RenderConfig(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

// Lima itself accepts the file (skipped where limactl isn't installed).
func TestLimaValidates(t *testing.T) {
	limactl, err := exec.LookPath("limactl")
	if err != nil {
		t.Skip("no limactl")
	}
	y, _ := RenderConfig(config.Compute{AgentsPubkey: agentsKey})
	path := filepath.Join(t.TempDir(), "fleet-compute.yaml")
	os.WriteFile(path, y, 0o600)
	cmd := exec.Command(limactl, "validate", path)
	cmd.Env = append(os.Environ(), "LIMA_HOME="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("limactl validate: %v\n%s", err, out)
	}
}

func TestLimaHomeStaysShort(t *testing.T) {
	if got := limaHomeFor("/Users/sam/Library/Application Support/Fleet"); got != "/Users/sam/Library/Application Support/Fleet/lima-home" {
		t.Errorf("short path moved: %s", got)
	}
	long := "/Users/" + strings.Repeat("x", 40) + "/Library/Application Support/Fleet"
	if got := limaHomeFor(long); !strings.HasSuffix(got, "/.fleet-lima") {
		t.Errorf("long path kept: %s", got)
	}
}
