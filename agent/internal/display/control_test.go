package display

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var (
	retina = Desc{1680, 1050, 3360, 2100}
	low    = Desc{1440, 900, 1440, 900}
	small  = Desc{1280, 800, 1280, 800}
)

type fake struct {
	cur     Desc
	applied []Desc
}

func (f *fake) Modes() ([]Mode, error) {
	return []Mode{{Desc: low}, {Desc: retina}, {Desc: small}, {Desc: low}}, nil
}
func (f *fake) Current() (Desc, error) { return f.cur, nil }
func (f *fake) Apply(m Mode) error     { f.applied = append(f.applied, m.Desc); f.cur = m.Desc; return nil }

func newFake() (*Control, *fake) {
	f := &fake{cur: retina}
	return NewControl(func() (Backend, error) { return f, nil }), f
}

func TestListSwitchRestore(t *testing.T) {
	c, f := newFake()
	st, _ := c.State()
	if st.Current != "3360x2100@1680x1050" || st.Changed || len(st.Modes) != 3 || st.Modes[0].ID != "3360x2100@1680x1050" || !st.Modes[0].Retina {
		t.Fatalf("%+v", st)
	}
	st, _ = c.Switch("1440x900@1440x900")
	if st.Current != "1440x900@1440x900" || st.Original != "3360x2100@1680x1050" || !st.Changed {
		t.Fatalf("%+v", st)
	}
	c.Switch("1280x800@1280x800")
	if st, _ := c.State(); st.Original != "3360x2100@1680x1050" {
		t.Fatalf("original moved: %+v", st)
	}
	st, _ = c.Switch("original")
	if st.Current != "3360x2100@1680x1050" || st.Changed || c.Changed() {
		t.Fatalf("%+v", st)
	}
	if _, err := c.Switch("1x1@1x1"); err != ErrNoSuchMode {
		t.Fatal(err)
	}
	if len(f.applied) != 3 {
		t.Fatalf("applied %v", f.applied)
	}
}

func TestIdleRestore(t *testing.T) {
	c, f := newFake()
	c.Switch("1440x900@1440x900")
	t0 := time.Unix(1000, 0)
	if c.IdleCheck(true, t0) || c.IdleCheck(false, t0.Add(10*time.Second)) || c.IdleCheck(false, t0.Add(69*time.Second)) {
		t.Fatal("restored too early")
	}
	if c.IdleCheck(true, t0.Add(70*time.Second)) || c.IdleCheck(false, t0.Add(80*time.Second)) {
		t.Fatal("share back should reset the clock")
	}
	if !c.IdleCheck(false, t0.Add(80*time.Second+IdleRestore)) || f.cur != retina {
		t.Fatal("did not restore")
	}
}

func TestHTTP(t *testing.T) {
	c, _ := newFake()
	ts := httptest.NewServer(c)
	defer ts.Close()
	post := func(body, origin string, csrf bool) int {
		req, _ := http.NewRequest("POST", ts.URL+"/mini/display", strings.NewReader(body))
		req.Header.Set("Origin", origin)
		if csrf {
			req.Header.Set("X-Fleet-Request", "1")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode
	}
	if code := post(`{"mode":"1440x900@1440x900"}`, "https://evil.example", true); code != 403 {
		t.Fatal(code)
	}
	if code := post(`{"mode":"1440x900@1440x900"}`, ts.URL, false); code != 403 {
		t.Fatal(code)
	}
	for _, b := range []string{"nope", `{"x":1}`, `{"mode":5}`} {
		if code := post(b, ts.URL, true); code != 400 {
			t.Fatalf("%s: %d", b, code)
		}
	}
	if code := post(`{"mode":"1x1@1x1"}`, ts.URL, true); code != 404 {
		t.Fatal(code)
	}
	if code := post(`{"mode":"1440x900@1440x900"}`, ts.URL, true); code != 200 {
		t.Fatal(code)
	}
	res, _ := http.Get(ts.URL + "/mini/display")
	var st State
	json.NewDecoder(res.Body).Decode(&st)
	if st.Current != "1440x900@1440x900" || !st.Changed {
		t.Fatalf("%+v", st)
	}
}

func TestShareActive(t *testing.T) {
	active := "tcp4       0      0  127.0.0.1.5900         127.0.0.1.50123        ESTABLISHED\n"
	idle := "tcp46 0 0 *.5900 *.* LISTEN\ntcp4 0 0 127.0.0.1.50123 127.0.0.1.5900 TIME_WAIT\ntcp4 0 0 10.0.0.5.22 1.2.3.4.5900 ESTABLISHED\n"
	if !ParseShareActive(active) || ParseShareActive(idle) {
		t.Fatal("netstat parsing")
	}
}

type lister struct {
	fake
	screens []Screen
	err     error
}

func (l *lister) Displays() ([]Screen, error) { return l.screens, l.err }

func TestStateListsDisplaysWhenTheBackendCan(t *testing.T) {
	two := []Screen{
		{ID: 1, Width: 1512, Height: 982, PixelWidth: 3024, PixelHeight: 1964, Main: true},
		{ID: 2, X: 1512, Y: -200, Width: 2560, Height: 1440, PixelWidth: 2560, PixelHeight: 1440},
	}
	l := &lister{fake: fake{cur: retina}, screens: two}
	st, err := NewControl(func() (Backend, error) { return l, nil }).State()
	if err != nil || len(st.Displays) != 2 || st.Displays[1].X != 1512 || !st.Displays[0].Main {
		t.Fatalf("%+v %v", st, err)
	}
	b, _ := json.Marshal(st)
	if !strings.Contains(string(b), `"displays":[{"id":1,"x":0,"y":0,"width":1512,"height":982,"pixel_width":3024,"pixel_height":1964,"main":true}`) {
		t.Fatal(string(b))
	}

	// A backend that can't list them, or fails to, still answers, without the field.
	l.err = errors.New("no")
	st, err = NewControl(func() (Backend, error) { return l, nil }).State()
	if err != nil || st.Displays != nil {
		t.Fatalf("%+v %v", st, err)
	}
	c, _ := newFake()
	st, _ = c.State()
	if b, _ := json.Marshal(st); strings.Contains(string(b), "displays") {
		t.Fatal(string(b))
	}
}
