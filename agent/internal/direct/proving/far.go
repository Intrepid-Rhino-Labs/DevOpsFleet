//go:build darwin

package proving

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

// farAnswer is what a device on another machine gets for its request to join. It doesn't believe the relay about it: the
// approval is tied to the invitation, and the Mac has to prove itself with what the admins signed.
type farAnswer struct {
	Approval   []byte   `json:"approval"`
	Lists      [][]byte `json:"lists"`
	Permission []byte   `json:"permission"`
	Mac        []byte   `json:"mac"`
	Relay      []byte   `json:"relay"` // its key
	Port       int      `json:"port"`
}

// Expect invites one person's device on another machine, for the screen and for an hour. It gives back the address and the
// code for ViewFrom there; left is closed when the device says it's done. The program compares the codes itself: that's for
// measuring only, since it's the admin who should. slow delays all that goes between the device and the relay, each way.
func (w *World) Expect(slow time.Duration) (at, code string, left <-chan struct{}, err error) {
	inv, err := w.OnAdmin.Invite(permit.JoinDevice, time.Now())
	if err != nil {
		return "", "", nil, err
	}
	ln, err := w.listenAt(w.at.IP.String())
	if err != nil {
		return "", "", nil, err
	}
	way, err := w.listenAt(w.at.IP.String())
	if err != nil {
		return "", "", nil, err
	}
	go delayed(way, w.at.String(), slow, func(n int) {
		w.mu.Lock()
		w.viewing += n
		w.mu.Unlock()
	})
	answer := func(raw []byte) (*farAnswer, error) {
		now := time.Now()
		who, err := inv.Receive(raw, now)
		if err != nil {
			return nil, err
		}
		ok, err := inv.Approve(w.OnAdmin, w.Admins[0], who.Compare, now)
		if err != nil {
			return nil, err
		}
		p, err := permit.Grant(w.Admins[0], who.Key, w.Mac.PublicKey(), "ada", []permit.Use{permit.Screen}, now, now.Add(time.Hour))
		if err != nil {
			return nil, err
		}
		w.mu.Lock()
		w.viewers = append(w.viewers, who.Key)
		w.mu.Unlock()
		return &farAnswer{ok, w.Service.News().Lists, p.Marshal(), w.Mac.PublicKey().Marshal(), w.relayKey.PublicKey().Marshal(), way.Addr().(*net.TCPAddr).Port}, nil
	}
	gone := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /join", func(rw http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 64<<10))
		if err == nil {
			var a *farAnswer
			if a, err = answer(raw); err == nil {
				json.NewEncoder(rw).Encode(a)
				return
			}
		}
		http.Error(rw, "no", http.StatusForbidden)
	})
	srv := &http.Server{ReadTimeout: 10 * time.Second, Handler: mux}
	go srv.Serve(ln)
	go func() { // it's done when the last of its connections to the relay ends
		defer close(gone)
		for had := false; ; time.Sleep(200 * time.Millisecond) {
			w.mu.Lock()
			n := w.viewing
			w.mu.Unlock()
			if had = had || n > 0; had && n == 0 {
				return
			}
		}
	}()
	return ln.Addr().String(), inv.Code(), gone, nil
}

// views says whether k is such a device's.
func (w *World) views(k ssh.PublicKey) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.viewers, func(v ssh.PublicKey) bool { return bytes.Equal(v.Marshal(), k.Marshal()) })
}

// View is a device's connection to a Mac on another machine.
type View struct {
	relay   *ssh.Client
	Session *ssh.Client // inside the relay's stream
}

// ViewFrom joins with a key that is made here and kept only in memory, and connects.
func ViewFrom(at, code string) (*View, error) {
	key := NewKey()
	j, err := permit.Answer(code, key, "viewer")
	if err != nil {
		return nil, err
	}
	req, err := j.Request()
	if err != nil {
		return nil, err
	}
	r, err := (&http.Client{Timeout: 10 * time.Second}).Post("http://"+at+"/join", "application/octet-stream", bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the relay said %s", r.Status)
	}
	var a farAnswer
	if err := json.NewDecoder(io.LimitReader(r.Body, permit.MaxNews)).Decode(&a); err != nil {
		return nil, err
	}
	trust, _, err := j.Finish(a.Approval, a.Lists, time.Now())
	if err != nil {
		return nil, err
	}
	pk, err := ssh.ParsePublicKey(a.Permission)
	if err != nil {
		return nil, err
	}
	permission, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("that isn't a permission")
	}
	mac, err := ssh.ParsePublicKey(a.Mac)
	if err != nil {
		return nil, err
	}
	relayKey, err := ssh.ParsePublicKey(a.Relay)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(at)
	if err != nil {
		return nil, err
	}
	relay, err := ssh.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(a.Port)), &ssh.ClientConfig{User: "admin",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.FixedHostKey(relayKey), Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	nc, err := direct.Through(relay, Ports.SSH)
	if err != nil {
		relay.Close()
		return nil, err
	}
	s, err := direct.Connect(nc, trust, permit.MacName(mac), key, permission)
	if err != nil {
		relay.Close()
		return nil, err
	}
	return &View{relay, s}, nil
}

// Today opens the screen the way it goes today, and Inside opens it inside the session.
func (v *View) Today() (io.ReadWriteCloser, error)  { return direct.Through(v.relay, RawPort) }
func (v *View) Inside() (io.ReadWriteCloser, error) { return direct.Screen(v.Session) }

func (v *View) Close() { v.relay.Close() }

// delayed passes connections on to addr, everything by d later, as a longer way would. It doesn't limit how much is on its way.
func delayed(ln net.Listener, addr string, d time.Duration, count func(int)) {
	type piece struct {
		due time.Time
		b   []byte
	}
	carry := func(to, from net.Conn) {
		defer to.Close()
		on := make(chan piece, 1<<16)
		go func() {
			defer close(on)
			for {
				b := make([]byte, 32<<10)
				n, err := from.Read(b)
				if n > 0 {
					on <- piece{time.Now().Add(d), b[:n]}
				}
				if err != nil {
					return
				}
			}
		}()
		for p := range on {
			time.Sleep(time.Until(p.due))
			if _, err := to.Write(p.b); err != nil {
				from.Close()
				for range on {
				}
				return
			}
		}
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			to, err := net.Dial("tcp", addr)
			if err != nil {
				c.Close()
				return
			}
			count(1)
			defer count(-1)
			go carry(to, c)
			carry(c, to)
		}()
	}
}

// StandIn is a screen that isn't one: it greets as Screen Sharing does, and then answers each 8 bytes, whose first four
// are a number, with that many bytes.
func StandIn() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	picture := make([]byte, 1<<20)
	for i := range picture {
		picture[i] = byte(i * i >> 7)
	}
	copy(picture, "what is on the screen")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, "RFB 003.889\n")
				for ask := make([]byte, 8); ; {
					if _, err := io.ReadFull(c, ask); err != nil {
						return
					}
					for n := int(ask[0])<<24 | int(ask[1])<<16 | int(ask[2])<<8 | int(ask[3]); n > 0; {
						k := min(n, len(picture))
						if _, err := c.Write(picture[:k]); err != nil {
							return
						}
						n -= k
					}
				}
			}()
		}
	}()
	return ln, nil
}
