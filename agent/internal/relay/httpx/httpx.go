// Package httpx holds the relay API's JSON conventions, as web/fleet-api.py had them: bodies are JSON objects
// with Content-Type application/json and a bounded length, and errors are {"error": "..."}.
package httpx

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
)

const MaxBody = 64 * 1024

// Problem is an error with the status the API answers it with.
type Problem = machines.Error

func Fail(code int, msg string) error { return &machines.Error{Code: code, Msg: msg} }

// ReadJSON decodes r's body, a JSON object of at most limit bytes, into v.
func ReadJSON(r *http.Request, limit int64, v any) error {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		return Fail(415, "expected application/json")
	}
	if r.ContentLength <= 0 || r.ContentLength > limit {
		return Fail(413, "body size")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return Fail(413, "body size")
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(b, &probe) != nil {
		return Fail(400, "expected a JSON object")
	}
	if err := json.Unmarshal(b, v); err != nil {
		return Fail(400, "invalid json: "+err.Error())
	}
	return nil
}

// Reply writes v as JSON with code. A nil v writes no body.
func Reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if v == nil {
		w.WriteHeader(code)
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		log.Printf("httpx: encoding a reply: %v", err)
		w.WriteHeader(500)
		return
	}
	w.WriteHeader(code)
	w.Write(b)
}

// Error writes err as {"error": ...}: with its own status when it is a Problem, else 500 with a plain message
// (the detail goes to the log, not to the caller).
func Error(w http.ResponseWriter, err error) {
	var p *Problem
	if errors.As(err, &p) {
		Reply(w, p.Code, map[string]string{"error": p.Msg})
		return
	}
	log.Printf("relay: %v", err)
	Reply(w, 500, map[string]string{"error": "the relay hit an error; see its log"})
}
