//go:build darwin

package direct

import (
	"errors"
	"sync"
)

// limits are how much may be open at once: connections, terminals and screens.
type limits [3]int

const (
	connections = iota
	terminals
	screens
)

var (
	perDevice = limits{8, 16, 4}
	inAll     = limits{64, 64, 16}
	setAside  = limits{4, 4, 2} // of inAll, for devices the owner keeps, so that others can't use up all of it
)

var errRoom = errors.New("too many are open")

// room counts what is open, for each device and in all. A device can't get more by connecting again.
type room struct {
	mu  sync.Mutex
	all limits
	of  map[string]*limits
}

// take takes one place, and gives back how to leave it.
func (r *room) take(what int, device string, kept bool) (leave func(), err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	most := inAll[what]
	if !kept {
		most -= setAside[what]
	}
	if r.of == nil {
		r.of = map[string]*limits{}
	}
	d := r.of[device]
	if d == nil {
		d = &limits{}
	}
	if d[what] >= perDevice[what] || r.all[what] >= most {
		return nil, errRoom
	}
	r.of[device] = d
	d[what]++
	r.all[what]++
	return sync.OnceFunc(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		d[what]--
		r.all[what]--
		if *d == (limits{}) {
			delete(r.of, device)
		}
	}), nil
}
