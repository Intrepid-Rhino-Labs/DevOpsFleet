package server

import (
	"net/http/httptest"
	"testing"
)

func TestClientIPBelievesOnlyALocalProxy(t *testing.T) {
	cases := []struct {
		behind      bool
		remote, xff string
		want        string
	}{
		{false, "203.0.113.5:1234", "198.51.100.1", "203.0.113.5"},
		{true, "203.0.113.5:1234", "198.51.100.1", "203.0.113.5"}, // not from loopback: ignored
		{true, "127.0.0.1:1234", "198.51.100.1", "198.51.100.1"},
		{true, "127.0.0.1:1234", "6.6.6.6, 198.51.100.1", "198.51.100.1"}, // the proxy's own entry, not the client's claim
		{true, "[::1]:1234", "2001:db8::7", "2001:db8::7"},
		{true, "127.0.0.1:1234", "not-an-ip", "127.0.0.1"},
		{true, "127.0.0.1:1234", "", "127.0.0.1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := (&Server{BehindProxy: c.behind}).clientIP(r); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}
