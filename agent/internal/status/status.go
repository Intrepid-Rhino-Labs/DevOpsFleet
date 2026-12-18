// Package status samples this Mac's system stats for the dashboard (the /status "system" object),
// matching what fleet-web.py reported.
package status

import (
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const DataVolume = "/System/Volumes/Data"

type System struct {
	Hostname    string    `json:"hostname"`
	OS          *string   `json:"os"`
	Arch        string    `json:"arch"`
	MemTotal    *uint64   `json:"mem_total"`
	CPUs        int       `json:"cpus"`
	Uptime      *int64    `json:"uptime"`
	Load        []float64 `json:"load"`
	CPU         *float64  `json:"cpu"`
	MemUsed     *uint64   `json:"mem_used"`
	DiskTotal   *uint64   `json:"disk_total"`
	DiskUsed    *uint64   `json:"disk_used"`
	ConsoleUser *string   `json:"console_user"`
	Sampled     int64     `json:"sampled"`
}

// CPUBusy is the busy share between two tick samples, in percent. Each sample is one or more cores'
// (user, system, idle, nice) ticks. The kernel's counters are 32 bits and wrap, so each change is worked
// out in 32 bits. A different number of cores between samples gives nil.
func CPUBusy(prev, cur []uint64) *float64 {
	if len(cur) == 0 || len(cur)%4 != 0 || len(prev) != len(cur) {
		return nil
	}
	var total, idle uint64
	for i := range cur {
		d := uint64(uint32(cur[i]) - uint32(prev[i]))
		total += d
		if i%4 == 2 {
			idle += d
		}
	}
	if total == 0 {
		return nil
	}
	v := float64(int(1000*float64(total-idle)/float64(total)+0.5)) / 10
	return &v
}

// Sampler keeps the latest sample; Run refreshes it every few seconds.
type Sampler struct {
	mu      sync.Mutex
	current System
	ticks   []uint64
	static  *staticInfo
}

type staticInfo struct {
	hostname string
	os       *string
	memTotal *uint64
	boot     *time.Time
}

func (s *Sampler) Current() any {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.current
	return c
}

func (s *Sampler) Run(every time.Duration) {
	s.Sample()
	for range time.Tick(every) {
		s.Sample()
	}
}

func (s *Sampler) Sample() {
	if s.static == nil {
		s.static = readStatic()
	}
	ticks := cpuTicks()
	cur := System{
		Hostname: s.static.hostname, OS: s.static.os, Arch: arch(), MemTotal: s.static.memTotal,
		CPUs: runtime.NumCPU(), Sampled: time.Now().Unix(), ConsoleUser: consoleUser(),
		MemUsed: memUsed(), Load: loadAvg(),
	}
	if s.static.boot != nil {
		up := int64(time.Since(*s.static.boot).Seconds())
		cur.Uptime = &up
	}
	var st unix.Statfs_t
	if unix.Statfs(DataVolume, &st) == nil {
		total := st.Blocks * uint64(st.Bsize)
		used := (st.Blocks - st.Bavail) * uint64(st.Bsize)
		cur.DiskTotal, cur.DiskUsed = &total, &used
	}
	s.mu.Lock()
	cur.CPU = CPUBusy(s.ticks, ticks)
	s.ticks = ticks
	s.current = cur
	s.mu.Unlock()
}

func arch() string {
	if runtime.GOARCH == "amd64" {
		return "x86_64"
	}
	return runtime.GOARCH
}

func readStatic() *staticInfo {
	si := &staticInfo{}
	if out, err := exec.Command("/usr/sbin/scutil", "--get", "LocalHostName").Output(); err == nil {
		si.hostname = strings.TrimSpace(string(out))
	}
	if si.hostname == "" {
		si.hostname, _ = os.Hostname()
	}
	if v, err := unix.Sysctl("kern.osproductversion"); err == nil {
		s := "macOS " + v
		si.os = &s
	}
	if v, err := unix.SysctlUint64("hw.memsize"); err == nil {
		si.memTotal = &v
	}
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil {
		t := time.Unix(tv.Sec, int64(tv.Usec)*1000)
		si.boot = &t
	}
	return si
}

func consoleUser() *string {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	u, err := user.LookupId(itoa(st.Uid))
	if err != nil {
		return nil
	}
	return &u.Username
}

func itoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
