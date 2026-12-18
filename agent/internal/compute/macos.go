package compute

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
)

// A macOS slot is a clone of a base: one macOS guest per macOS version, installed once from Apple's
// restore image and never leased itself. A clone shares its base's disk blocks until it writes, so
// cloning takes a fraction of a second and deleting one returns its space.

// MacOSImage is the macOS a base is installed from: Apple's restore image, its digest, and the
// version it installs.
type MacOSImage struct {
	Version  string
	Location string // an https URL, or a local path to the same image
	Digest   string
}

// PinnedMacOS is the macOS every macOS slot runs, as Lima 2.2.1's macos-26 template names it.
var PinnedMacOS = MacOSImage{
	Version:  "26.6.2",
	Location: "https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-75212/A2A24B94-1FC1-45A3-93F7-C51B02AF1F4D/UniversalMac_26.6.2_25G83_Restore.ipsw",
	Digest:   "sha256:885503b7f4b06609e9a512f2befd40f59730640a3f1233e3892d60affdd51c95",
}

// BasePrefix names each base's Lima instance: fleet-macos-<version>. It never matches SlotPrefix,
// so no lease's sweep deletes a base.
const BasePrefix = "fleet-macos-"

// A macOS slot's size when its lease names none. A macOS guest takes its whole memory from the Mac.
const (
	MacOSCPUs      = 4
	MacOSMemoryGiB = 6
)

const (
	baseRecord     = "fleet-base.json" // in a base's instance folder, written once the base is whole
	baseStartLimit = 90 * time.Minute  // downloading and installing macOS, then its first boot
)

var (
	macOSVersion  = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3})?$`)
	macOSLocation = regexp.MustCompile(`^(https://[A-Za-z0-9./_-]+|/[A-Za-z0-9./_ -]+)\.ipsw$`)
	macOSDigest   = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

func (s *SlotVMs) macOSImage() MacOSImage {
	if s.MacOS.Version != "" {
		return s.MacOS
	}
	return PinnedMacOS
}

func baseName(img MacOSImage) (string, error) {
	if !macOSVersion.MatchString(img.Version) || !macOSLocation.MatchString(img.Location) || !macOSDigest.MatchString(img.Digest) {
		return "", fmt.Errorf("malformed macOS image %+v", img)
	}
	return BasePrefix + img.Version, nil
}

// RenderMacOSBase is the Lima instance file for a base. What it must guarantee, and the tests check:
//   - no folder of the Mac is mounted, no port in the guest is forwarded to the Mac, and none of the
//     Mac owner's keys or name is copied in;
//   - Lima's own login is `lima`, apart from `runner`, the holder's login, so Lima's key never sits
//     in runner's authorized_keys;
//   - runner has passwordless sudo, and sshd takes keys only.
func RenderMacOSBase(img MacOSImage) ([]byte, error) {
	if _, err := baseName(img); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err := baseTemplate.Execute(&b, img)
	return b.Bytes(), err
}

var baseTemplate = template.Must(template.New("base").Parse(`# Written by fleet-agent. The macOS {{.Version}} base every macOS slot is cloned from; never leased itself.
minimumLimaVersion: 2.1.0
images:
- location: "{{.Location}}"
  arch: aarch64
  digest: "{{.Digest}}"
os: Darwin
arch: aarch64
vmType: vz
cpus: 4
memory: 6GiB
disk: 64GiB
# macOS's installer needs a display device. Each clone runs with none.
video:
  display: default
# Nothing from the Mac is shared with the guest.
mounts: []
ssh:
  loadDotSSHPubKeys: false
  forwardAgent: false
  forwardX11: false
# Ports opened in the guest stay in the guest: the holder reaches its SSH through the relay only.
portForwards:
- guestPortRange: [1, 65535]
  guestIP: 0.0.0.0
  ignore: true
- guestPortRange: [1, 65535]
  guestIP: 127.0.0.1
  ignore: true
# Lima's own login, which the agent uses. Its comment stands in for the Mac owner's name, which Lima
# copies by default.
user:
  name: lima
  comment: Lima
  home: /Users/lima
provision:
- mode: system
  script: |
    #!/bin/sh
    set -eux
    # The holder's login. Its password is made again in each clone, and nobody learns it.
    if ! id runner >/dev/null 2>&1; then
      sysadminctl -addUser runner -fullName runner -shell /bin/zsh -home /Users/runner -password "$(openssl rand -base64 30)"
      id runner
    fi
    [ -d /Users/runner/Library ] || ditto "/System/Library/User Template/English.lproj" /Users/runner
    chown -R runner:staff /Users/runner
    chmod 700 /Users/runner
    install -d -m 700 -o runner -g staff /Users/runner/.ssh
    printf 'runner ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/fleet-runner
    chmod 440 /etc/sudoers.d/fleet-runner
    visudo -cf /etc/sudoers.d/fleet-runner
    # Lima's login has a password every clone would share: keep it for root alone, so each clone can
    # change it to one of its own (macOS asks for the old one, as the login holds a secure token).
    install -d -m 700 -o root -g wheel /var/db/fleet
    if [ -f /Users/lima/password ]; then
      mv /Users/lima/password /var/db/fleet/lima-password
      chown root:wheel /var/db/fleet/lima-password
      chmod 600 /var/db/fleet/lima-password
    fi
    test -s /var/db/fleet/lima-password
    cat > /etc/ssh/sshd_config.d/000-fleet.conf <<'SSHD'
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitRootLogin no
    AllowUsers lima runner
    SSHD
    # Every connection from the relay reaches this sshd from one address (loopback, over the agent's
    # link), so OpenSSH's per-source penalties would lock all of them out at once.
    if sshd -T 2>/dev/null | grep -qi '^persourcepenalties'; then
      echo 'PerSourcePenaltyExemptList 127.0.0.1/32,::1/128,192.168.5.2/32' >> /etc/ssh/sshd_config.d/000-fleet.conf
    fi
    sshd -t
    # Read by the agent, as Lima's login, before it records the base whole.
    echo whole > /var/db/fleet-base
    chmod 644 /var/db/fleet-base
`))

// Marks the provisioning scripts leave, readable by Lima's login: the base's once it is whole, and
// each clone's once it has its own host keys and passwords, holding its hostname.
const (
	baseMark  = "/var/db/fleet-base"
	cloneMark = "/var/db/fleet-instance"
)

// macOSLeaseScript runs on each boot of a clone, as root, before Lima calls it ready. Once per
// clone it makes the guest's own SSH host keys and logins' passwords, which a clone otherwise shares
// with its base and every other clone, then marks the clone with its hostname. The agent pins the
// host key only once it reads that mark (cloneMark).
const macOSLeaseScript = `#!/bin/sh
set -eu
id=$(awk '/^local-hostname:/ {print $2}' /Volumes/cidata/meta-data)
mark=` + cloneMark + `
if [ "$(cat "$mark" 2>/dev/null || true)" != "$id" ]; then
  rm -f /etc/ssh/ssh_host_*
  ssh-keygen -A
  dscl . -passwd /Users/runner "$(openssl rand -base64 30)"
  dscl . -passwd /Users/lima "$(cat /var/db/fleet/lima-password)" "$(openssl rand -base64 30)"
  rm -f /var/db/fleet/lima-password
  echo "$id" > "$mark"
  chmod 644 "$mark"
fi
# Remote Login lets in only admins and this group's members, and runner is no admin.
dsmemberutil checkmembership -U runner -G com.apple.access_ssh | grep -q 'is a member' ||
  dseditgroup -o edit -a runner -t user com.apple.access_ssh
`

type provision struct {
	Mode        string `json:"mode"`
	Script      string `json:"script,omitempty"`
	Path        string `json:"path,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Permissions string `json:"permissions,omitempty"`
	Content     string `json:"content,omitempty"`
}

// MacOSCloneArgs are the limactl clone arguments that make lease spec's guest from base: its size,
// no display, and its own provisioning in place of the base's, which writes runner's
// authorized_keys on each boot to hold the lease's key alone.
func MacOSCloneArgs(base, name string, spec slots.Spec) ([]string, error) {
	if !slotID.MatchString(spec.ID) || name != SlotPrefix+spec.ID {
		return nil, fmt.Errorf("bad lease id %q", spec.ID)
	}
	if !holderKey.MatchString(spec.Pubkey) {
		return nil, errors.New("the lease's key is missing or not an ed25519 key")
	}
	cpus, mem := spec.Size.CPUs, spec.Size.MemoryGiB
	if cpus == 0 && mem == 0 {
		cpus, mem = MacOSCPUs, MacOSMemoryGiB
	}
	if cpus < 1 || cpus > 64 || mem < slots.MinMacOSMemoryGiB || mem > 512 {
		return nil, fmt.Errorf("macOS slot size out of range: %d CPU, %d GiB memory", cpus, mem)
	}
	// limactl's --set reads JSON's \u escapes as plain text, so the script's > and & go in as they are.
	var prov bytes.Buffer
	enc := json.NewEncoder(&prov)
	enc.SetEscapeHTML(false)
	if err := enc.Encode([]provision{
		{Mode: "system", Script: macOSLeaseScript},
		{Mode: "data", Path: "/Users/runner/.ssh/authorized_keys", Owner: "runner:staff", Permissions: "600", Content: spec.Pubkey + "\n"},
	}); err != nil {
		return nil, err
	}
	return []string{"clone", "--tty=false", base, name, "--cpus", strconv.Itoa(cpus), "--memory", strconv.Itoa(mem),
		"--set", `.video.display = "none"`, "--set", ".provision = " + strings.TrimSpace(prov.String())}, nil
}

// roomForMacOS is nil when another macOS guest may run beside the ones in this LIMA_HOME that run
// now, other than name: Apple's license allows two per Mac, and Virtualization.framework holds to it.
func (s *SlotVMs) roomForMacOS(ctx context.Context, name string) error {
	insts, err := s.list(ctx)
	if err != nil {
		return err
	}
	n := 0
	for _, i := range insts {
		if i.Name != name && i.Status == "Running" && i.Config.OS == "Darwin" {
			n++
		}
	}
	if n >= slots.MacOSMaxCount {
		return fmt.Errorf("%d macOS guests run on this Mac already, the most Apple's license allows", n)
	}
	return nil
}

// ensureBase returns the base of the pinned macOS, building it first if it isn't whole. A base is
// whole once its record names its version and image; one without that record is a build that was
// cut off, and is made again from the start. A build that fails deletes what it made, so no base
// runs unwatched after it.
func (s *SlotVMs) ensureBase(ctx context.Context, shim string) (_ string, err error) {
	img := s.macOSImage()
	name, err := baseName(img)
	if err != nil {
		return "", err
	}
	want, _ := json.Marshal(map[string]string{"version": img.Version, "digest": img.Digest})
	rec := filepath.Join(s.home(), name, baseRecord)
	if got, err := os.ReadFile(rec); err == nil && bytes.Equal(bytes.TrimSpace(got), want) {
		return name, nil
	}
	if err := s.delete(ctx, name); err != nil {
		return "", err
	}
	if err := s.roomForMacOS(ctx, name); err != nil {
		return "", err
	}
	yaml, err := RenderMacOSBase(img)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(s.home(), name+"-*.yaml")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(yaml)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			if derr := s.delete(context.Background(), name); derr != nil {
				err = fmt.Errorf("%w; deleting the unfinished base: %v", err, derr)
			}
		}
	}()
	if out, err := s.guarded(ctx, shim, "create", "--tty=false", "--name", name, f.Name()).CombinedOutput(); err != nil {
		return "", fmt.Errorf("limactl create: %v: %s", err, tail(out))
	}
	if out, err := s.guarded(ctx, shim, "start", "--tty=false", "--timeout", baseStartLimit.String(), name).CombinedOutput(); err != nil {
		return "", fmt.Errorf("limactl start of the macOS base: %v: %s", err, tail(out))
	}
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := s.cmd(sctx, "shell", name, "sw_vers", "-productVersion").Output()
	if err != nil {
		return "", fmt.Errorf("reading the base's macOS version: %w", err)
	}
	if v := strings.TrimSpace(string(out)); v != img.Version {
		return "", fmt.Errorf("the base runs macOS %q, not %s", v, img.Version)
	}
	if out, err := s.cmd(sctx, "shell", name, "cat", baseMark).Output(); err != nil || strings.TrimSpace(string(out)) != "whole" {
		return "", fmt.Errorf("the base's provisioning didn't finish (%s): see %s", baseMark, filepath.Join(s.home(), name, "serialv.log"))
	}
	// A clean shutdown, so every clone starts from a disk macOS left whole.
	if out, err := s.cmd(ctx, "stop", name).CombinedOutput(); err != nil {
		return "", fmt.Errorf("limactl stop of the macOS base: %v: %s", err, tail(out))
	}
	tmp := rec + ".new"
	if err := os.WriteFile(tmp, want, 0o600); err != nil {
		return "", err
	}
	return name, os.Rename(tmp, rec)
}

// cloned is nil when the running guest name holds its own host keys and passwords, as its mark says.
func (s *SlotVMs) cloned(ctx context.Context, name string) error {
	out, err := s.cmd(ctx, "shell", name, "cat", cloneMark).Output()
	if err != nil || strings.TrimSpace(string(out)) != "lima-"+name {
		return fmt.Errorf("the macOS guest hasn't made its own host keys yet (%s: %q, %v)", cloneMark, tail(out), err)
	}
	return nil
}

// cloneMacOS makes lease spec's guest, name, from the pinned macOS's base.
func (s *SlotVMs) cloneMacOS(ctx context.Context, shim, name string, spec slots.Spec) error {
	base, err := s.ensureBase(ctx, shim)
	if err != nil {
		return err
	}
	args, err := MacOSCloneArgs(base, name, spec)
	if err != nil {
		return err
	}
	if out, err := s.cmd(ctx, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("limactl clone: %v: %s", err, tail(out))
	}
	return nil
}

// DeleteUnfinishedBases removes every base without its record, as a build the agent was stopped in
// the middle of leaves it, perhaps running. The agent runs it as it starts, before any build.
func (s *SlotVMs) DeleteUnfinishedBases(ctx context.Context) error {
	return s.deleteBases(ctx, func(name string) bool {
		_, err := os.Stat(filepath.Join(s.home(), name, baseRecord))
		return errors.Is(err, os.ErrNotExist)
	})
}

// DeleteBases removes every macOS base, as when the Mac leaves the fleet. A clone keeps its own
// copy of the blocks it shares with its base, so deleting a base takes nothing from a slot.
func (s *SlotVMs) DeleteBases(ctx context.Context) error {
	return s.deleteBases(ctx, func(string) bool { return true })
}

func (s *SlotVMs) deleteBases(ctx context.Context, which func(name string) bool) error {
	if _, err := os.Stat(filepath.Join(s.Dir, "lima", "bin", "limactl")); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if _, err := os.Stat(s.home()); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	insts, err := s.list(ctx)
	if err != nil {
		return err
	}
	for _, i := range insts {
		if strings.HasPrefix(i.Name, BasePrefix) && which(i.Name) {
			if err := s.delete(ctx, i.Name); err != nil {
				return err
			}
		}
	}
	return nil
}
