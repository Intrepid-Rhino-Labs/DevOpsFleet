//go:build darwin

package main

import (
	"strings"
	"testing"
	"time"
)

func TestTheMeterTimesOnlyAnswersToSomethingNew(t *testing.T) {
	m, now := &meter{}, time.Now()
	at := func(ms int) time.Time { return now.Add(time.Duration(ms) * time.Millisecond) }
	m.sent(at(0)) // while signing in
	m.came(at(50), 1000)
	if len(m.answers) != 0 {
		t.Fatal("signing in was timed")
	}
	m.came(at(60), pictures)
	m.sent(at(70)) // pictures are still coming, so the next one may not be the answer
	m.came(at(80), 10)
	if len(m.answers) != 0 {
		t.Fatal("a picture that was on its way was taken for the answer")
	}
	m.sent(at(500))
	m.sent(at(505))
	m.came(at(520), 10)
	m.came(at(521), 10)
	if len(m.answers) != 1 || m.answers[0] != 20*time.Millisecond {
		t.Fatal(m.answers)
	}
	m.came(at(3000), 5)
	if m.most != 1000+pictures+30 || !strings.Contains(m.String(), "20.0 ms (middle)") {
		t.Fatal(m.most, m)
	}
}
