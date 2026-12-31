//go:build darwin

package proving

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// A Mac on another machine joins with these two messages, which go through the relay. Neither end believes the relay:
// what matters in them is tied to the invitation, and the rest only says how to reach it.
type farRequest struct {
	Request []byte `json:"request"`
	Tunnel  string `json:"tunnel"` // the key it will sign in to the relay with
}

type farAnswer struct {
	Approval []byte       `json:"approval"`
	Lists    [][]byte     `json:"lists"`
	Relay    string       `json:"relay"` // its key
	Port     int          `json:"port"`
	Ports    config.Ports `json:"ports"`
}

// Expect invites a Mac on another machine. It gives back the address and the code for JoinFrom there. joined gets the
// Mac when it's online. The codes on the two screens are compared here by the program: that's for measuring only, since
// it's the admin who should. slow delays all that this Mac's tunnel carries, each way.
func (w *World) Expect(name string, slow time.Duration) (at, code string, joined <-chan *Mac, err error) {
	inv, err := w.OnAdmin.Invite(permit.JoinMac, time.Now())
	if err != nil {
		return "", "", nil, err
	}
	host := w.at.IP.String()
	ln, err := w.listenAt(host)
	if err != nil {
		return "", "", nil, err
	}
	way, err := w.listenAt(host)
	if err != nil {
		return "", "", nil, err
	}
	go delayed(way, w.at.String(), slow)
	out := make(chan *Mac, 1)
	n := 10 * len(w.Service.all())
	ports := config.Ports{SSH: Ports.SSH + n, Web: Ports.Web + n, VNC: RawPort + n}
	answer := func(r *http.Request) (*farAnswer, error) {
		var q farRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&q); err != nil {
			return nil, err
		}
		tun, _, _, _, err := ssh.ParseAuthorizedKey([]byte(q.Tunnel))
		if err != nil {
			return nil, err
		}
		now := time.Now()
		who, err := inv.Receive(q.Request, now)
		if err != nil {
			return nil, err
		}
		ok, err := inv.Approve(w.OnAdmin, w.Admins[0], who.Compare, now)
		if err != nil {
			return nil, err
		}
		m := &Mac{Name: name, Key: who.Key, w: w, tunKey: onlyPublic{tun}, ports: ports}
		w.Service.mu.Lock()
		w.Service.macs = append(w.Service.macs, m)
		w.Service.mu.Unlock()
		w.Service.gw.Recheck() // the device may open its ports from now on
		go func() {
			if m.until(true) == nil {
				out <- m
			}
		}()
		return &farAnswer{ok, w.Service.News().Lists, string(ssh.MarshalAuthorizedKey(w.relayKey.PublicKey())), way.Addr().(*net.TCPAddr).Port, ports}, nil
	}
	srv := &http.Server{ReadTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		a, err := answer(r)
		if err != nil {
			http.Error(rw, "no", http.StatusForbidden)
			return
		}
		json.NewEncoder(rw).Encode(a)
	})}
	go srv.Serve(ln)
	return ln.Addr().String(), inv.Code(), out, nil
}

// onlyPublic is a key whose other half is on another machine.
type onlyPublic struct{ k ssh.PublicKey }

func (k onlyPublic) PublicKey() ssh.PublicKey { return k.k }
func (onlyPublic) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("not here")
}

// JoinFrom is the other machine's part. Its keys are made here and are gone when it ends, which is when the relay goes or
// after most. screen is the address of its screen, which it also offers the way screens go today, to compare.
func JoinFrom(at, code, screen string, most time.Duration) error {
	key, tun := NewKey(), NewKey()
	j, err := permit.Answer(code, key, "far")
	if err != nil {
		return err
	}
	req, err := j.Request()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(farRequest{req, string(ssh.MarshalAuthorizedKey(tun.PublicKey()))})
	r, err := (&http.Client{Timeout: 10 * time.Second}).Post("http://"+at+"/", "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("the relay said %s", r.Status)
	}
	var a farAnswer
	if err := json.NewDecoder(io.LimitReader(r.Body, permit.MaxNews)).Decode(&a); err != nil {
		return err
	}
	trust, cert, err := j.Finish(a.Approval, a.Lists, time.Now())
	if err != nil {
		return err
	}
	srv := &direct.Server{Key: key, Trust: trust, Screen: func() (net.Conn, error) { return net.DialTimeout("tcp", screen, 5*time.Second) }}
	if err := srv.UseCertificate(cert); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	go srv.Serve(ln)
	tunnel.LocalSSH, tunnel.LocalVNC = ln.Addr().String(), screen
	host, _, err := net.SplitHostPort(at)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), most)
	defer cancel()
	was := false
	tunnel.Run(ctx, &config.Config{ID: "far", Mode: config.ModeNative, Ports: a.Ports, AgentKey: "unused",
		Relay: config.Relay{Host: host, Port: a.Port, User: "tunnel", HostKey: a.Relay}}, tun, srv.News(), func(s tunnel.State) {
		if s.Connected {
			was = true
		} else if was {
			cancel()
		}
	})
	return nil
}

// ConnectTo goes from the device to any Mac, through the relay.
func (w *World) ConnectTo(m *Mac, uses ...permit.Use) (*ssh.Client, error) {
	p, err := permit.Grant(w.Admins[0], w.Device.PublicKey(), m.Key, "ada", uses, time.Now(), time.Now().Add(time.Hour))
	if err != nil {
		return nil, err
	}
	nc, err := direct.Through(w.Relay, m.ports.SSH)
	if err != nil {
		return nil, err
	}
	return direct.Connect(nc, w.OnDevice, permit.MacName(m.Key), w.Device, p)
}

// RawScreen opens m's screen the way it goes today.
func (w *World) RawScreen(m *Mac) (net.Conn, error) { return direct.Through(w.Relay, m.ports.VNC) }

// delayed passes connections on to addr, everything by d later, as a longer way would. It doesn't limit how much is on its way.
func delayed(ln net.Listener, addr string, d time.Duration) {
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
