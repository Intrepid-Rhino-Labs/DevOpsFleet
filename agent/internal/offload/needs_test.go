package offload

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const needsOut = `node 22.23.3     ready      v22.23.3
xcode            needs you  install Xcode from the App Store there, then: setup --here
claude token     optional   for offload agent
docker (colima)  needs you  quit Docker Desktop there: Colima won't start beside it
on that mac      needs you  python3 worker.py setup --here
offload: setup follow needs-you xcode,docker-(colima)
`

const needsWhat = `xcode, docker (colima)
xcode: install Xcode from the App Store there, then: setup --here
docker (colima): quit Docker Desktop there: Colima won't start beside it
on that mac: python3 worker.py setup --here`

func TestOnlyASetupThatEndsNeedingAPersonCounts(t *testing.T) {
	if what, ok := needsYou(needsOut, 1, "follow"); !ok || what != needsWhat {
		t.Fatalf("%v %q", ok, what)
	}
	if what, ok := needsYou("offload: setup follow needs-you xcode,ui\n", 1, "follow"); !ok || what != "xcode,ui" {
		t.Fatalf("%v %q", ok, what)
	}
	missing := strings.Replace(needsOut, "needs-you xcode,docker-(colima)", "missing node-22.23.3", 1)
	for name, c := range map[string]struct {
		out      string
		code     int
		follower string
	}{
		"a missing tool": {missing, 1, "follow"}, "another exit code": {needsOut, 255, "follow"},
		"another follower": {needsOut, 1, "other"}, "something after it": {needsOut + "offload: lost the connection\n", 1, "follow"},
		"nothing": {"", 1, "follow"}, "ready": {"offload: setup follow ready\n", 1, "follow"},
	} {
		if what, ok := needsYou(c.out, c.code, c.follower); ok {
			t.Errorf("%s: %q", name, what)
		}
	}
}

func TestAFollowerThatNeedsAPersonPassesTheLeadersChecks(t *testing.T) {
	h, f := leaderHome(t), newFake()
	f.setupSays = needsOut
	var needs *NeedsYou
	if err := leaderChecks(h, f).Leader(context.Background(), task()); !errors.As(err, &needs) || needs.What != needsWhat {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), " run --cwd ") {
		t.Fatal("the test job never ran")
	}
	// Anything else that's wrong still fails the run.
	f.jobPasses = false
	if err := leaderChecks(h, f).Leader(context.Background(), task()); err == nil || errors.As(err, &needs) || !strings.Contains(err.Error(), "test job didn't pass") {
		t.Fatal(err)
	}
}

func TestTheSetupStepGoesOnWhenAPersonIsNeeded(t *testing.T) {
	h, f := leaderHome(t), newFake()
	d := &doer{r: &Runner{Home: h, Checks: leaderChecks(h, f)}, t: task()}
	step := func(command string) error {
		_, err := d.do(context.Background(), Step{Name: "offload", Input: map[string]string{"command": command}})
		return err
	}
	f.setupSays = needsOut
	if err := step("offload setup"); err != nil {
		t.Fatal(err)
	}
	f.setupSays = strings.Replace(needsOut, "needs-you", "missing", 1)
	if err := step("offload setup"); err == nil || !strings.Contains(err.Error(), "it failed (1)") {
		t.Fatal(err)
	}
}

func TestChecksThatNeedAPersonFinishTheRun(t *testing.T) {
	r, p, _ := drive(t)
	p.do = func(context.Context, string) error { return &NeedsYou{"xcode"} }
	r.set("a", "checking")
	until(t, "it's reported", func() bool { return r.said() == "a checked xcode" })
	r, p, _ = drive(t)
	p.do = func(context.Context, string) error { return &NeedsYou{"xcode"} }
	r.set("b", "setting-up")
	until(t, "only the checks may end that way", func() bool { return strings.HasPrefix(r.said(), "b failed ") })
}
