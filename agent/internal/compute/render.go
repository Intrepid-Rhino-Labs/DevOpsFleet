package compute

import (
	"bytes"
	"fmt"
	"regexp"
	"text/template"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
)

// APIPort is where the VM reaches this Mac's forward to the agents API: Lima's host.lima.internal
// (192.168.5.2) leads to the Mac's localhost, where the tunnel package listens (APIListen).
const (
	HostAddr = "192.168.5.2"
	APIPort  = 17700
)

var bareKey = regexp.MustCompile(`^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$`)

// privateRanges are what a container may never reach (besides the one API address): the VM, the
// Mac, the LAN, Tailscale, link-local and the rest of the special-purpose ranges.
var privateRanges = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4"}

// RenderConfig is the Lima instance file. What it must guarantee, and the tests check:
//   - no folder of the Mac is mounted (Lima mounts the home folder unless told otherwise);
//   - no port in the VM is forwarded to the Mac (Lima forwards listening ports by default);
//   - only the agents server's key logs in as `fleet`, which drives Docker;
//   - containers reach the open web and the agents API address, and nothing private, from boot on.
func RenderConfig(c config.Compute) ([]byte, error) {
	c = withDefaults(c)
	if !bareKey.MatchString(c.AgentsPubkey) {
		return nil, fmt.Errorf("the agents server's key is missing or malformed")
	}
	if c.CPUs < 1 || c.CPUs > 64 || c.MemoryGiB < 2 || c.MemoryGiB > 512 || c.DiskGiB < 20 || c.DiskGiB > 4096 {
		return nil, fmt.Errorf("VM size out of range: %d CPU, %d GiB memory, %d GiB disk", c.CPUs, c.MemoryGiB, c.DiskGiB)
	}
	var b bytes.Buffer
	err := limaTemplate.Execute(&b, map[string]any{
		"C": c, "Host": HostAddr, "APIPort": APIPort, "Ranges": privateRanges,
	})
	return b.Bytes(), err
}

var limaTemplate = template.Must(template.New("lima").Parse(`# Written by fleet-agent. The VM where the agents server runs its containers.
minimumLimaVersion: 2.0.0
base:
- template:_images/ubuntu-lts
vmType: vz
cpus: {{.C.CPUs}}
memory: "{{.C.MemoryGiB}}GiB"
disk: "{{.C.DiskGiB}}GiB"
# Nothing from the Mac is shared with the VM.
mounts: []
containerd:
  system: false
  user: false
ssh:
  loadDotSSHPubKeys: false
  forwardAgent: false
  forwardX11: false
# Ports opened in the VM stay in the VM (the agents server reaches it through its SSH only).
portForwards:
- guestPortRange: [1, 65535]
  guestIP: 0.0.0.0
  ignore: true
- guestPortRange: [1, 65535]
  guestIP: 127.0.0.1
  ignore: true
provision:
- mode: system
  script: |
    #!/bin/bash
    set -eux -o pipefail
    # cloud-init makes new SSH host keys when Lima gives the VM a new instance id, as it does on a
    # restart. The agents server pins the key, so the VM keeps the keys of its first boot.
    keep=/var/lib/fleet/ssh-host-keys
    if [ -d "$keep" ]; then
      cp -p "$keep"/ssh_host_* /etc/ssh/
    else
      install -d -m 700 "$keep"
      cp -p /etc/ssh/ssh_host_* "$keep"/
    fi
    # The firewall exists before Docker starts, so no container ever runs without it.
    cat > /usr/local/sbin/fleet-firewall <<'FW'
    #!/bin/sh
    set -e
    chain() { iptables -N "$1" 2>/dev/null || iptables -F "$1"; }
    hook() { iptables -C "$1" -i "$2" -j "$3" 2>/dev/null || iptables -I "$1" -i "$2" -j "$3"; }
    chain FLEET-BOXES
    iptables -A FLEET-BOXES -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A FLEET-BOXES -p tcp -d {{.Host}} --dport {{.APIPort}} -j RETURN
    {{- range .Ranges}}
    iptables -A FLEET-BOXES -d {{.}} -j DROP
    {{- end}}
    iptables -A FLEET-BOXES -j RETURN
    iptables -N DOCKER-USER 2>/dev/null || true
    hook DOCKER-USER docker0 FLEET-BOXES
    hook DOCKER-USER br-+ FLEET-BOXES
    chain FLEET-BOXES-IN
    iptables -A FLEET-BOXES-IN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A FLEET-BOXES-IN -j DROP
    hook INPUT docker0 FLEET-BOXES-IN
    hook INPUT br-+ FLEET-BOXES-IN
    for c in FORWARD INPUT; do
      for i in docker0 br-+; do ip6tables -C $c -i $i -j DROP 2>/dev/null || ip6tables -I $c -i $i -j DROP; done
    done
    FW
    chmod 755 /usr/local/sbin/fleet-firewall
    cat > /etc/systemd/system/fleet-firewall.service <<'UNIT'
    [Unit]
    Description=Fleet: keep containers off private networks
    Before=docker.service
    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=/usr/local/sbin/fleet-firewall
    [Install]
    WantedBy=multi-user.target docker.service
    UNIT
    systemctl daemon-reload
    systemctl enable --now fleet-firewall.service
    mkdir -p /etc/docker
    printf '%s\n' '{"dns": ["1.1.1.1", "8.8.8.8"], "ipv6": false}' > /etc/docker/daemon.json
    command -v docker >/dev/null 2>&1 || { export DEBIAN_FRONTEND=noninteractive; curl -fsSL https://get.docker.com | sh; }
    # The agents server's login: Docker only, no forwarding.
    id fleet >/dev/null 2>&1 || useradd --create-home --shell /bin/bash fleet
    usermod -aG docker fleet
    usermod -aG docker "{{"{{"}}.User{{"}}"}}"
    install -d -m 700 -o fleet -g fleet /home/fleet/.ssh
    printf '%s\n' '{{.C.AgentsPubkey}}' > /home/fleet/.ssh/authorized_keys
    chown fleet:fleet /home/fleet/.ssh/authorized_keys
    chmod 600 /home/fleet/.ssh/authorized_keys
    cat > /etc/ssh/sshd_config.d/60-fleet.conf <<'SSHD'
    PasswordAuthentication no
    Match User fleet
      AllowTcpForwarding no
      AllowStreamLocalForwarding no
      X11Forwarding no
      PermitTTY no
      AllowAgentForwarding no
    SSHD
    # Every connection from the relay reaches this sshd from one address (Lima's gateway, or
    # loopback over the agent's link), so OpenSSH's per-source penalties would lock all of them
    # out at once. The relay's own sshd guards the internet edge.
    if sshd -T 2>/dev/null | grep -qi '^persourcepenalties'; then
      echo 'PerSourcePenaltyExemptList 127.0.0.1/32,::1/128,192.168.5.2/32' > /etc/ssh/sshd_config.d/59-fleet-penalties.conf
    fi
    systemctl reload ssh || systemctl reload sshd
    systemctl restart docker
# Probes run as the Lima user, not root.
probes:
- script: |
    #!/bin/bash
    set -eux -o pipefail
    timeout 300s bash -c "until systemctl is-active --quiet docker; do sleep 3; done"
    sudo iptables -C DOCKER-USER -i docker0 -j FLEET-BOXES
  hint: See /var/log/cloud-init-output.log in the VM
`))

// RenderSlot is the Lima instance file for a leased linux slot. What it must guarantee, and the
// tests check:
//   - no folder of the Mac is mounted and no port in the VM is forwarded to the Mac;
//   - `ubuntu`, with passwordless sudo, logs in with the lease's key only;
//   - the VM and its containers reach the open web and nothing private, from boot on. Its holder is
//     root in it and can lift that, so the rule keeps the jobs it runs off the Mac's networks, not
//     the holder.
func RenderSlot(s slots.Spec) ([]byte, error) {
	if !slotID.MatchString(s.ID) {
		return nil, fmt.Errorf("bad lease id %q", s.ID)
	}
	if !holderKey.MatchString(s.Pubkey) {
		return nil, fmt.Errorf("the lease's key is missing or not an ed25519 key")
	}
	z := s.Size
	if z.CPUs < 1 || z.CPUs > 64 || z.MemoryGiB < slots.MinMemoryGiB || z.MemoryGiB > 512 || z.DiskGiB < slots.MinDiskGiB || z.DiskGiB > 4096 {
		return nil, fmt.Errorf("slot size out of range: %d CPU, %d GiB memory, %d GiB disk", z.CPUs, z.MemoryGiB, z.DiskGiB)
	}
	var b bytes.Buffer
	err := slotTemplate.Execute(&b, map[string]any{"S": s, "Ranges": privateRanges, "DNS": limaDNS})
	return b.Bytes(), err
}

// limaDNS is the resolver Lima's network gives the VM: its hostResolver, answering on the gateway's
// port 53 (seen in a slot VM's resolvectl on Lima 2.2.1). Only port 53 of the gateway is let through.
const limaDNS = HostAddr

var (
	slotID    = regexp.MustCompile(`^[a-f0-9]{16}$`)
	holderKey = regexp.MustCompile(`^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$`)
)

var slotTemplate = template.Must(template.New("slot").Parse(`# Written by fleet-agent. Lease {{.S.ID}}'s slot: deleted, disk and all, when the lease ends.
minimumLimaVersion: 2.0.0
base:
- template:_images/ubuntu-lts
vmType: vz
cpus: {{.S.Size.CPUs}}
memory: "{{.S.Size.MemoryGiB}}GiB"
disk: "{{.S.Size.DiskGiB}}GiB"
# Lima's own login, which the agent uses; named so the holder doesn't learn the Mac's user name.
user:
  name: lima
# Nothing from the Mac is shared with the VM.
mounts: []
containerd:
  system: false
  user: false
ssh:
  loadDotSSHPubKeys: false
  forwardAgent: false
  forwardX11: false
# Ports opened in the VM stay in the VM: the holder reaches its SSH through the relay only.
portForwards:
- guestPortRange: [1, 65535]
  guestIP: 0.0.0.0
  ignore: true
- guestPortRange: [1, 65535]
  guestIP: 127.0.0.1
  ignore: true
provision:
- mode: system
  script: |
    #!/bin/bash
    set -eux -o pipefail
    # The lease pins the first boot's host key, so a restart keeps it (cloud-init would make new ones).
    keep=/var/lib/fleet/ssh-host-keys
    if [ -d "$keep" ]; then
      cp -p "$keep"/ssh_host_* /etc/ssh/
    else
      install -d -m 700 "$keep"
      cp -p /etc/ssh/ssh_host_* "$keep"/
    fi
    cat > /usr/local/sbin/fleet-firewall <<'FW'
    #!/bin/sh
    set -e
    chain() { iptables -N "$1" 2>/dev/null || iptables -F "$1"; }
    hook() { iptables -C "$1" $2 -j "$3" 2>/dev/null || iptables -I "$1" $2 -j "$3"; }
    chain FLEET-SLOT
    iptables -A FLEET-SLOT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A FLEET-SLOT -o lo -j RETURN
    iptables -A FLEET-SLOT -p udp -d {{.DNS}} --dport 53 -j RETURN
    iptables -A FLEET-SLOT -p tcp -d {{.DNS}} --dport 53 -j RETURN
    {{- range .Ranges}}
    iptables -A FLEET-SLOT -d {{.}} -j DROP
    {{- end}}
    iptables -A FLEET-SLOT -j RETURN
    hook OUTPUT "" FLEET-SLOT
    iptables -N DOCKER-USER 2>/dev/null || true
    hook DOCKER-USER "-i docker0" FLEET-SLOT
    hook DOCKER-USER "-i br-+" FLEET-SLOT
    chain FLEET-BOXES-IN
    iptables -A FLEET-BOXES-IN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A FLEET-BOXES-IN -j DROP
    hook INPUT "-i docker0" FLEET-BOXES-IN
    hook INPUT "-i br-+" FLEET-BOXES-IN
    ip6tables -C OUTPUT -d fc00::/7 -j DROP 2>/dev/null || ip6tables -I OUTPUT -d fc00::/7 -j DROP
    for c in FORWARD INPUT; do
      for i in docker0 br-+; do ip6tables -C $c -i $i -j DROP 2>/dev/null || ip6tables -I $c -i $i -j DROP; done
    done
    FW
    chmod 755 /usr/local/sbin/fleet-firewall
    cat > /etc/systemd/system/fleet-firewall.service <<'UNIT'
    [Unit]
    Description=Fleet: keep this slot and its containers off private networks
    Before=docker.service network-online.target
    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=/usr/local/sbin/fleet-firewall
    [Install]
    WantedBy=multi-user.target docker.service
    UNIT
    systemctl daemon-reload
    systemctl enable --now fleet-firewall.service
    mkdir -p /etc/docker
    printf '%s\n' '{"dns": ["1.1.1.1", "8.8.8.8"], "ipv6": false}' > /etc/docker/daemon.json
    command -v docker >/dev/null 2>&1 || { export DEBIAN_FRONTEND=noninteractive; curl -fsSL https://get.docker.com | sh; }
    # The holder's login: the lease's key only, passwordless sudo, as on a cloud host.
    id ubuntu >/dev/null 2>&1 || useradd --create-home --shell /bin/bash ubuntu
    usermod -aG docker ubuntu
    printf '%s\n' 'ubuntu ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-fleet-ubuntu
    chmod 440 /etc/sudoers.d/90-fleet-ubuntu
    install -d -m 700 -o ubuntu -g ubuntu /home/ubuntu/.ssh
    printf '%s\n' '{{.S.Pubkey}}' > /home/ubuntu/.ssh/authorized_keys
    chown ubuntu:ubuntu /home/ubuntu/.ssh/authorized_keys
    chmod 600 /home/ubuntu/.ssh/authorized_keys
    printf '%s\n' 'PasswordAuthentication no' 'KbdInteractiveAuthentication no' > /etc/ssh/sshd_config.d/60-fleet.conf
    # Every holder connection reaches this sshd from loopback, over the agent's link, so OpenSSH's
    # per-source penalties would lock all of them out at once. The relay's sshd guards the edge.
    if sshd -T 2>/dev/null | grep -qi '^persourcepenalties'; then
      echo 'PerSourcePenaltyExemptList 127.0.0.1/32,::1/128' > /etc/ssh/sshd_config.d/59-fleet-penalties.conf
    fi
    systemctl reload ssh || systemctl reload sshd
    systemctl restart docker
probes:
- script: |
    #!/bin/bash
    set -eux -o pipefail
    timeout 300s bash -c "until systemctl is-active --quiet docker; do sleep 3; done"
    sudo iptables -C OUTPUT -j FLEET-SLOT
    sudo test -s /home/ubuntu/.ssh/authorized_keys
  hint: See /var/log/cloud-init-output.log in the VM
`))
