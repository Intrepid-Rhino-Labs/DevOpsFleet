package offload

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// Phases does this Mac's work in each part of a run. Each is called at most once in a run, and must stop
// soon after ctx ends. An error fails the run, except a *NeedsYou from Check, which finishes it.
type Phases interface {
	Join(ctx context.Context, machine string, t Task) error  // the follower says who it is
	Look(ctx context.Context, machine string, t Task) error  // sends this Mac's plan
	SetUp(ctx context.Context, machine string, t Task) error // carries it out
	Check(ctx context.Context, machine string, t Task) error // Fleet's own checks, not Claude's
}

// Relay is what Driver needs from the relay.
type Relay interface {
	Task(ctx context.Context) (machine string, task *Task, err error)
	Report(ctx context.Context, run, what, text string) error
}

// Driver follows the relay's task for this Mac, and does one thing at a time. Nothing is ever tried again:
// a new run starts over, with new approvals.
type Driver struct {
	Relay  Relay
	Phases Phases
	Poll   time.Duration
	// Lost is how long the relay can be out of reach before any work is stopped. Planned steps don't ask
	// again, so without this they would carry on after an admin cancelled the run.
	Lost time.Duration
	Log  func(format string, args ...any)
	// Stopped says whether a run was stopped on this Mac (Fleet.app's Stop). A watcher of its own checks
	// it, so a Stop works at once even while a call to the relay hangs. Nil: never.
	Stopped func(run string) bool
	// Show is told what's running after every change: an empty run means nothing. Nil: nobody is told.
	Show func(SetupStatus)

	shown   SetupStatus
	running atomic.Pointer[work] // what the loop runs now, for watchStops
}

type work struct {
	run, state string
	since      time.Time
	cancel     context.CancelFunc
	done       chan error
}

// Run follows tasks until ctx ends, and stops any work before it returns.
func (d *Driver) Run(ctx context.Context) {
	var now *work
	began := map[string]bool{} // "run state", for the current run only
	current := ""
	heard := time.Now()
	stop := func(why string) {
		if now != nil {
			d.Log("offload setup: stopping: %s", why)
			now.cancel()
			<-now.done
			now = nil
			d.show(nil)
		}
	}
	defer stop("the agent is stopping")
	go d.watchStops(ctx)

	tick := time.NewTimer(0)
	defer tick.Stop()
	for {
		var done chan error
		if now != nil {
			done = now.done
		}
		select {
		case <-ctx.Done():
			return
		case err := <-done:
			now.cancel()
			run, state := now.run, now.state
			now = nil
			d.show(nil)
			d.finish(ctx, run, state, err)
		case <-tick.C:
			// A call that hangs must not keep work going past Lost.
			pollCtx, cancel := context.WithTimeout(ctx, max(d.Lost-time.Since(heard), d.Poll))
			machine, task, err := d.Relay.Task(pollCtx)
			cancel()
			tick.Reset(d.Poll)
			if err != nil {
				if now != nil && time.Since(heard) >= d.Lost {
					run := now.run
					stop("the relay can't be reached")
					why := "The relay couldn't be reached, so setup was stopped."
					if d.stopped(run) {
						why = stoppedHere
					}
					d.report(ctx, run, "failed", why)
				}
				continue
			}
			heard = time.Now()
			if task == nil {
				stop("the run ended")
				d.show(nil) // also when this Mac was only waiting, such as a follower while the leader checks
				continue
			}
			if task.Run != current {
				stop("there's a new run")
				current = task.Run
				clear(began)
			}
			if now != nil && now.state != task.State {
				stop("the run moved on")
			}
			if now == nil && d.stopped(task.Run) {
				// Stopped while nothing ran here, such as while an admin decides: the run ends now.
				if !began["stopped"] {
					began["stopped"] = true
					d.report(ctx, task.Run, "failed", stoppedHere)
				}
				d.show(nil)
				continue
			}
			do := d.phase(task.State)
			if now != nil || do == nil || began[task.State] {
				if now == nil {
					d.showWaiting(task) // so Fleet.app can stop it before the next phase starts
				} else {
					d.show(now)
				}
				continue
			}
			began[task.State] = true
			now = start(ctx, machine, *task, do)
			d.show(now)
		}
	}
}

const stoppedHere = "Setup was stopped on this Mac."

func (d *Driver) stopped(run string) bool { return d.Stopped != nil && d.Stopped(run) }

// watchStops ends the running phase as soon as its run is stopped on this Mac. The loop then sees it end.
func (d *Driver) watchStops(ctx context.Context) {
	if d.Stopped == nil {
		return
	}
	t := time.NewTicker(d.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if w := d.running.Load(); w != nil && d.stopped(w.run) {
				w.cancel()
			}
		}
	}
}

// show tells Show what's running, only when that changes.
func (d *Driver) show(w *work) {
	d.running.Store(w)
	if d.Show == nil {
		return
	}
	s := SetupStatus{}
	if w != nil {
		s = SetupStatus{Run: w.run, State: w.state, Since: w.since}
	}
	if s.Run != d.shown.Run || s.State != d.shown.State {
		d.shown = s
		d.Show(s)
	}
}

// showWaiting shows a run this Mac is part of while nothing runs here, such as while an admin decides.
func (d *Driver) showWaiting(t *Task) {
	d.running.Store(nil)
	if d.Show == nil || (d.shown.Run == t.Run && d.shown.State == t.State) {
		return
	}
	d.shown = SetupStatus{Run: t.Run, State: t.State, Since: time.Now()}
	d.Show(d.shown)
}

func (d *Driver) phase(state string) func(context.Context, string, Task) error {
	switch state {
	case "waiting":
		return d.Phases.Join
	case "looking":
		return d.Phases.Look
	case "setting-up":
		return d.Phases.SetUp
	case "checking":
		return d.Phases.Check
	}
	return nil // waiting for the other Mac or an admin, or a state this agent doesn't know
}

func start(ctx context.Context, machine string, t Task, do func(context.Context, string, Task) error) *work {
	ctx, cancel := context.WithCancel(ctx)
	w := &work{t.Run, t.State, time.Now(), cancel, make(chan error, 1)}
	go func() {
		defer close(w.done) // so stop can wait for it, whoever took the result
		defer func() {
			if r := recover(); r != nil {
				w.done <- errors.New("Fleet's agent failed") // the details stay out of what's sent
			}
		}()
		err := do(ctx, machine, t)
		if err == nil {
			err = ctx.Err() // work that was told to stop didn't finish
		}
		w.done <- err
	}()
	return w
}

func (d *Driver) finish(ctx context.Context, run, state string, err error) {
	if err != nil && d.stopped(run) {
		d.Log("offload setup: %s was stopped on this Mac", state)
		d.report(ctx, run, "failed", stoppedHere)
		return
	}
	var needs *NeedsYou
	if state == "checking" && errors.As(err, &needs) {
		d.Log("offload setup: checked, and %v", needs)
		d.report(ctx, run, "checked", needs.What)
		return
	}
	if err != nil {
		d.Log("offload setup: %s failed: %v", state, err)
		d.report(ctx, run, "failed", err.Error())
		return
	}
	switch state { // a plan that was sent is what finishes looking
	case "setting-up":
		d.report(ctx, run, "set-up", "")
	case "checking":
		d.report(ctx, run, "checked", "")
	}
}

// report tries a few times: the relay takes each report only once, so sending it again is safe. If it
// never arrives, the run waits until an admin cancels it. It can't move on.
func (d *Driver) report(ctx context.Context, run, what, text string) {
	for i := 0; i < 3; i++ {
		callCtx, cancel := context.WithTimeout(ctx, d.Lost)
		err := d.Relay.Report(callCtx, run, what, text)
		cancel()
		var no *Refused
		if err == nil || errors.As(err, &no) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.Poll):
		}
	}
	d.Log("offload setup: couldn't report %q", what)
}

// Report makes a Client a Relay.
func (c *Client) Report(ctx context.Context, run, what, text string) error {
	_, err := Run{c, run}.Report(ctx, what, text)
	return err
}
