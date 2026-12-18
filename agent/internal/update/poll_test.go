package update

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeRelay struct {
	req     *Request
	err     error
	reports []string
	asked   string
}

func (f *fakeRelay) Requested(_ context.Context, current string) (*Request, error) {
	f.asked = current
	return f.req, f.err
}
func (f *fakeRelay) Report(_ context.Context, id string, ok bool, msg string) error {
	s := "fail"
	if ok {
		s = "ok"
	}
	f.reports = append(f.reports, id+" "+s+" "+msg)
	return nil
}

func newPoll(relay *fakeRelay, installs *[]string, fail error) *Poll {
	return &Poll{Relay: relay, Current: "0.2.9", Log: func(string, ...any) {},
		Install: func(_ context.Context, v string) (string, error) {
			*installs = append(*installs, v)
			if fail != nil {
				return "", fail
			}
			return "Installed Fleet " + v, nil
		}}
}

func TestPollInstallsANewerRequestOnceAndReports(t *testing.T) {
	relay := &fakeRelay{req: &Request{ID: "r1", Version: "0.2.10"}}
	var installs []string
	p := newPoll(relay, &installs, nil)
	p.Tick(context.Background())
	p.Tick(context.Background()) // the relay still asks until the new version reports in
	if len(installs) != 1 || installs[0] != "0.2.10" {
		t.Fatal(installs)
	}
	if len(relay.reports) != 1 || relay.reports[0] != "r1 ok Installed Fleet 0.2.10" || p.Last() != "Installed Fleet 0.2.10" {
		t.Fatal(relay.reports, p.Last())
	}
	relay.req = &Request{ID: "r2", Version: "0.2.10"} // asked again: tried again
	p.Tick(context.Background())
	if len(installs) != 2 {
		t.Fatal(installs)
	}
}

func TestPollRefusesAnOlderOrSameRequestWithoutInstalling(t *testing.T) {
	for _, v := range []string{"0.2.8", "junk"} {
		relay := &fakeRelay{req: &Request{ID: "r", Version: v}}
		var installs []string
		p := newPoll(relay, &installs, nil)
		p.Tick(context.Background())
		if len(installs) != 0 || len(relay.reports) != 1 || relay.reports[0][:6] != "r fail" {
			t.Fatal(v, installs, relay.reports)
		}
	}
}

func TestPollReportsAFailedInstall(t *testing.T) {
	relay := &fakeRelay{req: &Request{ID: "r", Version: "0.3.0"}}
	var installs []string
	newPoll(relay, &installs, errors.New("macOS didn't accept the release's notarization")).Tick(context.Background())
	if len(relay.reports) != 1 || relay.reports[0] != "r fail macOS didn't accept the release's notarization" {
		t.Fatal(relay.reports)
	}
}

func TestPollDoesNothingWithoutARequestOrRelay(t *testing.T) {
	for _, relay := range []*fakeRelay{{}, {err: errors.New("down")}} {
		var installs []string
		newPoll(relay, &installs, nil).Tick(context.Background())
		if len(installs) != 0 || len(relay.reports) != 0 {
			t.Fatal(installs, relay.reports)
		}
	}
}

func TestHTTPRelaySendsTheAgentKey(t *testing.T) {
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/update" || r.Method != http.MethodPost || r.Header.Get("X-Key") != "k" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		got = append(got, body)
		w.Write([]byte(`{"request":{"id":"r1","version":"0.3.0"}}`))
	}))
	defer srv.Close()
	r := HTTPRelay{Dashboard: srv.URL + "/", AgentKey: "k", Header: "X-Key", Client: srv.Client()}
	req, err := r.Requested(context.Background(), "0.2.9")
	if err != nil || *req != (Request{ID: "r1", Version: "0.3.0"}) {
		t.Fatal(req, err)
	}
	if err := r.Report(context.Background(), "r1", true, "done"); err != nil {
		t.Fatal(err)
	}
	if got[0]["op"] != "get" || got[0]["version"] != "0.2.9" || got[1]["op"] != "result" || got[1]["id"] != "r1" || got[1]["ok"] != true {
		t.Fatal(got)
	}
	if _, err := (HTTPRelay{Dashboard: srv.URL, AgentKey: "bad", Header: "X-Key", Client: srv.Client()}).Requested(context.Background(), "0.2.9"); err == nil {
		t.Fatal("a refused call wasn't an error")
	}
}

func TestPollSaysItsVersionAndIgnoresARequestItAlreadyMeets(t *testing.T) {
	relay := &fakeRelay{req: &Request{ID: "r", Version: "0.2.9"}}
	var installs []string
	newPoll(relay, &installs, nil).Tick(context.Background())
	if relay.asked != "0.2.9" || len(installs) != 0 || len(relay.reports) != 0 {
		t.Fatal(relay.asked, installs, relay.reports)
	}
}
