package status

import (
	"testing"
	"time"
)

func TestCPUBusy(t *testing.T) {
	if v := CPUBusy([]uint64{100, 100, 1000, 0}, []uint64{120, 110, 1070, 0}); v == nil || *v != 30 {
		t.Fatalf("%v", v)
	}
	if CPUBusy(nil, []uint64{1, 2, 3, 4}) != nil || CPUBusy([]uint64{1, 2, 3, 4}, []uint64{1, 2, 3, 4}) != nil {
		t.Fatal("expected nil")
	}
	// Two cores: every core's ticks count.
	if v := CPUBusy([]uint64{0, 0, 0, 0, 0, 0, 0, 0}, []uint64{10, 0, 10, 0, 0, 0, 20, 0}); v == nil || *v != 25 {
		t.Fatalf("%v", v)
	}
	// A counter that wrapped past 2^32 is a small change, not a huge one.
	if v := CPUBusy([]uint64{1<<32 - 5, 0, 100, 0}, []uint64{5, 0, 110, 0}); v == nil || *v != 50 {
		t.Fatalf("%v", v)
	}
	// A core more or less, or a broken sample, gives nothing.
	if CPUBusy([]uint64{1, 2, 3, 4}, []uint64{1, 2, 3, 4, 5, 6, 7, 8}) != nil || CPUBusy([]uint64{1, 2, 3}, []uint64{2, 3, 4}) != nil {
		t.Fatal("expected nil")
	}
}

// Readings less than a second apart must differ: macOS hands repeated host_statistics callers its last
// numbers, which made CPU come back empty about 1 run in 3.
func TestCPUTicksAreFreshEvenWhenReadOften(t *testing.T) {
	prev := cpuTicks()
	if len(prev) == 0 || len(prev)%4 != 0 {
		t.Fatalf("%v", prev)
	}
	for i := 0; i < 15; i++ {
		time.Sleep(60 * time.Millisecond)
		cur := cpuTicks()
		if CPUBusy(prev, cur) == nil {
			t.Fatalf("reading %d didn't change in 60 ms", i+2)
		}
		prev = cur
	}
}

func TestSampleOnThisMac(t *testing.T) {
	s := &Sampler{}
	s.Sample()
	time.Sleep(300 * time.Millisecond) // CPU busy needs ticks to pass between samples
	s.Sample()
	c := s.Current().(System)
	if c.Hostname == "" || c.OS == nil || c.MemTotal == nil || c.MemUsed == nil || *c.MemUsed > *c.MemTotal ||
		c.DiskTotal == nil || c.Uptime == nil || len(c.Load) != 3 || c.CPUs == 0 || c.CPU == nil || c.ConsoleUser == nil {
		t.Fatalf("incomplete sample: %+v", c)
	}
}
