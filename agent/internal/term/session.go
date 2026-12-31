// Package term keeps terminal sessions alive on this Mac and streams them to browsers, with the
// same WebSocket protocol as the original fleet-web.py (so term.js and the dashboard are unchanged).
package term

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

const (
	ReplayBytes   = 1 << 20
	viewerBacklog = 512
	tailBytes     = 256
)

var oscTitle = regexp.MustCompile("\x1b\\][02];([^\x07\x1b]*)(?:\x07|\x1b\\\\)")

// Shell is the program each session runs (as a login shell). Tests replace it.
var Shell = "/bin/zsh"

type message struct {
	text bool
	data []byte
}

// Viewer is one browser connection. Output goes through a bounded queue so a slow viewer can
// never stall the shell; one that falls behind is dropped and reconnects.
type Viewer struct {
	out    chan message
	closed chan struct{}
	once   sync.Once
	close_ func(code int, reason string)
}

func newViewer(closeFn func(code int, reason string)) *Viewer {
	return &Viewer{out: make(chan message, viewerBacklog), closed: make(chan struct{}), close_: closeFn}
}

func (v *Viewer) send(m message) {
	select {
	case <-v.closed:
	case v.out <- m:
	default:
		v.Close(1013, "too slow; reconnecting")
	}
}

func (v *Viewer) Close(code int, reason string) {
	v.once.Do(func() {
		close(v.closed)
		if v.close_ != nil {
			v.close_(code, reason)
		}
	})
}

type Session struct {
	ID      string
	Started time.Time

	cmd *exec.Cmd
	pty *os.File

	mu      sync.Mutex
	viewers map[*Viewer]struct{}
	replay  []byte
	tail    []byte
	title   string
	osc     string
	oscAt   time.Time
	fg      int
	fgAt    time.Time
	fgName  string
	ended   bool
	cols    uint16
	rows    uint16
	onEnd   func(*Session)
}

// LoginShell is the shell a terminal runs, not yet started.
func LoginShell(id string) *exec.Cmd {
	home, _ := os.UserHomeDir()
	cmd := exec.Command(Shell)
	cmd.Args = []string{"-" + filepath.Base(Shell)} // login shell
	cmd.Dir = home
	cmd.Env = []string{
		"HOME=" + home, "USER=" + os.Getenv("USER"), "LOGNAME=" + os.Getenv("USER"), "SHELL=" + Shell,
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "TERM=xterm-256color", "COLORTERM=truecolor",
		"LANG=en_US.UTF-8", "FLEET_SESSION=" + id,
	}
	return cmd
}

func startSession(id string, onEnd func(*Session)) (*Session, error) {
	cmd := LoginShell(id)
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 24, Cols: 80})
	if err != nil {
		return nil, err
	}
	s := &Session{ID: id, Started: time.Now(), cmd: cmd, pty: f, viewers: map[*Viewer]struct{}{}, cols: 80, rows: 24,
		fg: -1, onEnd: onEnd}
	go s.readLoop()
	return s, nil
}

func (s *Session) readLoop() {
	buf := make([]byte, 64*1024)
	for {
		n, err := s.pty.Read(buf)
		if n > 0 {
			s.output(append([]byte(nil), buf[:n]...))
		}
		if err != nil {
			s.end()
			return
		}
	}
}

func (s *Session) output(data []byte) {
	s.mu.Lock()
	s.replay = append(s.replay, data...)
	if len(s.replay) > ReplayBytes {
		cut := len(s.replay) - ReplayBytes
		if nl := bytes.IndexByte(s.replay[cut:], '\n'); nl >= 0 {
			cut += nl + 1
		}
		s.replay = append([]byte(nil), s.replay[cut:]...)
	}
	scan := append(append([]byte(nil), s.tail...), data...)
	for _, m := range oscTitle.FindAllSubmatchIndex(scan, -1) {
		if m[1] > len(s.tail) {
			s.osc = string(bytes.TrimSpace(scan[m[2]:m[3]]))
			s.oscAt = time.Now()
		}
	}
	if len(scan) > tailBytes {
		scan = scan[len(scan)-tailBytes:]
	}
	s.tail = scan
	viewers := s.viewerList()
	s.mu.Unlock()
	s.updateTitle()
	for _, v := range viewers {
		v.send(message{data: data})
	}
}

func (s *Session) viewerList() []*Viewer {
	out := make([]*Viewer, 0, len(s.viewers))
	for v := range s.viewers {
		out = append(out, v)
	}
	return out
}

// Title: the program's own (OSC 0/2) if it set one since the foreground changed, else the
// foreground program's name, else the shell's.
func (s *Session) computeTitle() string {
	if s.osc != "" && !s.oscAt.Before(s.fgAt) {
		return s.osc
	}
	if s.fg > 0 && s.fg != s.cmd.Process.Pid && s.fgName != "" {
		return s.fgName
	}
	return filepath.Base(Shell)
}

func (s *Session) Title() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.title != "" {
		return s.title
	}
	return s.computeTitle()
}

func (s *Session) updateTitle() {
	s.mu.Lock()
	t := s.computeTitle()
	changed := t != s.title
	s.title = t
	viewers := s.viewerList()
	s.mu.Unlock()
	if changed {
		msg, _ := json.Marshal(map[string]string{"type": "title", "title": t})
		for _, v := range viewers {
			v.send(message{text: true, data: msg})
		}
	}
}

// pollForeground notices when a different program takes over the terminal.
func (s *Session) pollForeground() {
	pgid, err := unix.IoctlGetInt(int(s.pty.Fd()), unix.TIOCGPGRP)
	if err != nil {
		return
	}
	s.mu.Lock()
	if pgid == s.fg {
		s.mu.Unlock()
		return
	}
	s.fg, s.fgAt = pgid, time.Now()
	s.fgName = ""
	pid := s.cmd.Process.Pid
	s.mu.Unlock()
	name := ""
	if pgid != pid {
		name = procName(pgid)
	}
	s.mu.Lock()
	s.fgName = name
	s.mu.Unlock()
	s.updateTitle()
}

func procName(pid int) string {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return ""
	}
	b := kp.Proc.P_comm[:]
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte(b[i])
	}
	return string(out)
}

func (s *Session) Attach(v *Viewer) {
	s.mu.Lock()
	s.viewers[v] = struct{}{}
	replay := append([]byte(nil), s.replay...)
	s.mu.Unlock()
	for i := 0; i < len(replay); i += 256 * 1024 {
		v.send(message{data: replay[i:min(i+256*1024, len(replay))]})
	}
	msg, _ := json.Marshal(map[string]string{"type": "title", "title": s.Title()})
	v.send(message{text: true, data: msg})
}

func (s *Session) Detach(v *Viewer) {
	s.mu.Lock()
	delete(s.viewers, v)
	s.mu.Unlock()
}

func (s *Session) Viewers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.viewers)
}

func (s *Session) Write(p []byte) {
	_, _ = s.pty.Write(p)
}

func (s *Session) setSize(cols, rows uint16) {
	_ = pty.Setsize(s.pty, &pty.Winsize{Cols: cols, Rows: rows})
}

// Resize; with redraw, briefly one row shorter so the running program repaints for a new viewer.
func (s *Session) Resize(cols, rows int, redraw bool) {
	c, r := uint16(max(2, min(cols, 1000))), uint16(max(2, min(rows, 1000)))
	s.mu.Lock()
	s.cols, s.rows = c, r
	s.mu.Unlock()
	if redraw {
		s.setSize(c, r-1)
		time.AfterFunc(80*time.Millisecond, func() {
			s.mu.Lock()
			c, r := s.cols, s.rows
			s.mu.Unlock()
			s.setSize(c, r)
		})
		return
	}
	s.setSize(c, r)
}

// Kill hangs up the session's process group, then kills it if it is still there after 3 s.
func (s *Session) Kill() {
	pid := s.cmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGHUP)
	time.AfterFunc(3*time.Second, func() {
		s.mu.Lock()
		ended := s.ended
		s.mu.Unlock()
		if !ended {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
	})
}

func (s *Session) end() {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	viewers := s.viewerList()
	s.viewers = map[*Viewer]struct{}{}
	s.mu.Unlock()
	_ = s.pty.Close()
	go s.cmd.Wait()
	for _, v := range viewers {
		v.Close(1000, "session ended")
	}
	if s.onEnd != nil {
		s.onEnd(s)
	}
}
