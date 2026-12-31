package tunnel

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"golang.org/x/crypto/ssh"
)

// SlotPort is a lease's relay port and how to reach its slot's SSH on this Mac.
type SlotPort struct {
	Lease string
	Port  int
	Dial  func() (net.Conn, error)
}

var (
	slotsEvery      = 3 * time.Second
	slotRetry       = 10 * time.Second
	slotDialTimeout = 15 * time.Second
)

// RunSlots carries each port carried() lists, while it lists it, each over an SSH connection of
// its own to the relay. The relay's sshd reads a Mac's allowed ports when a connection logs in, so
// a port it allows only once its lease is ready needs a connection made after that: one refused
// is tried again on a new connection. A port no longer listed, or listed for another lease, has
// its connection closed, which ends the relay's listener and every connection through it.
func RunSlots(ctx context.Context, cfg *config.Config, signer ssh.Signer, carried func() []SlotPort) {
	type running struct {
		lease  string
		cancel context.CancelFunc
	}
	var wg sync.WaitGroup
	open := map[int]running{}
	t := time.NewTicker(slotsEvery)
	defer t.Stop()
	for {
		want := map[int]SlotPort{}
		for _, p := range carried() {
			want[p.Port] = p
		}
		for port, r := range open {
			if w, ok := want[port]; !ok || w.Lease != r.lease {
				r.cancel()
				delete(open, port)
			}
		}
		for port, p := range want {
			if _, ok := open[port]; ok {
				continue
			}
			pctx, cancel := context.WithCancel(ctx)
			open[port] = running{p.Lease, cancel}
			wg.Add(1)
			go func() {
				defer wg.Done()
				carrySlot(pctx, cfg, signer, p)
			}()
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
		}
	}
}

// carrySlot keeps p's forward up until ctx ends.
func carrySlot(ctx context.Context, cfg *config.Config, signer ssh.Signer, p SlotPort) {
	failing := ""
	for ctx.Err() == nil {
		err := slotSession(ctx, cfg, signer, p)
		if ctx.Err() != nil {
			return
		}
		if err.Error() != failing {
			log.Printf("tunnel: slot port %d (lease %s): %v; retrying", p.Port, p.Lease, err)
			failing = err.Error()
		}
		select {
		case <-ctx.Done():
		case <-time.After(slotRetry):
		}
	}
}

// slotSession is one connection carrying p's port, until it drops or ctx ends.
func slotSession(ctx context.Context, cfg *config.Config, signer ssh.Signer, p SlotPort) error {
	cc, err := dialConfig(cfg, signer)
	if err != nil {
		return err
	}
	cc.Timeout = slotDialTimeout
	addr := net.JoinHostPort(cfg.Relay.Host, strconv.Itoa(cfg.Relay.Port))
	d := net.Dialer{Timeout: slotDialTimeout, KeepAlive: 30 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cc)
	if err != nil {
		raw.Close()
		return err
	}
	client := ssh.NewClient(conn, nil, reqs)
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	ok, _, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(&forwardRequest{"localhost", uint32(p.Port)}))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("relay refused port %d (the lease isn't ready there yet)", p.Port)
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(keepaliveEvery):
			}
			if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				client.Close()
				return
			}
		}
	}()
	room := newRoom()
	for nc := range chans {
		var fp forwardedPayload
		if nc.ChannelType() != "forwarded-tcpip" || ssh.Unmarshal(nc.ExtraData(), &fp) != nil || int(fp.Port) != p.Port {
			nc.Reject(ssh.Prohibited, "unknown port")
			continue
		}
		go room.pipe(nc, p.Dial)
	}
	return fmt.Errorf("connection closed")
}
