package offload

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Claude starts `fleet-agent setup-gate`, which is ServeMCP: it passes each tool call to the agent over a
// private socket and passes back the answer. Everything is decided in the agent. If any part of that
// fails, Claude gets an error, which it treats as a no.

type schema map[string]any

func object(required []string, props schema) schema {
	return schema{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

var mcpTools = []schema{
	{"name": "approve", "description": "Fleet's permission handler. Claude Code calls it; never call it yourself.",
		"inputSchema": schema{"type": "object", "properties": schema{"tool_name": schema{"type": "string"},
			"input": schema{"type": "object"}, "tool_use_id": schema{"type": "string"}}, "required": []string{"tool_name", "input"}}},
	{"name": "inventory", "description": "Facts about this Mac that setup needs. Takes no input.",
		"inputSchema": object([]string{}, schema{})},
	{"name": "submit_plan", "description": "Sends your notes about this Mac to the admin, with the steps Fleet will take. Call it once, at the end.",
		"inputSchema": object([]string{"notes"}, schema{"notes": schema{"type": "string"}})},
}

// Call is one tool call, as the agent gets it.
type Call struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

// Reply is the agent's answer. Exactly one of Text and Error is set.
type Reply struct {
	Text  string `json:"text,omitempty"`
	Error string `json:"error,omitempty"`
}

// ServeMCP answers Claude on in and out until in ends. Calls are passed to the agent one at a time.
func ServeMCP(in io.Reader, out io.Writer, pass func(Call) (Reply, error)) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 64<<10), maxLine)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	for lines.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Version   string          `json:"protocolVersion"`
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if err := json.Unmarshal(lines.Bytes(), &m); err != nil {
			return errors.New("that isn't an MCP message")
		}
		if len(m.ID) == 0 {
			continue // a notification
		}
		answer := schema{"jsonrpc": "2.0", "id": m.ID}
		switch m.Method {
		case "initialize":
			answer["result"] = schema{"protocolVersion": m.Params.Version, "capabilities": schema{"tools": schema{}},
				"serverInfo": schema{"name": "fleet", "version": "1"}}
		case "tools/list":
			answer["result"] = schema{"tools": mcpTools}
		case "tools/call":
			text, failed := "", true
			switch r, err := pass(Call{m.Params.Name, m.Params.Arguments}); {
			case err != nil:
				text = "Fleet's agent can't be reached, so this was denied"
			case r.Error != "" || r.Text == "":
				text = r.Error
			default:
				text, failed = r.Text, false
			}
			answer["result"] = schema{"content": []schema{{"type": "text", "text": text}}, "isError": failed}
		case "ping":
			answer["result"] = schema{}
		default:
			answer["error"] = schema{"code": -32601, "message": "unknown method"}
		}
		if err := enc.Encode(answer); err != nil {
			return err
		}
	}
	return lines.Err()
}

// Dial returns a pass for ServeMCP that asks the agent on its socket, with a new connection each time.
func Dial(socket string, wait time.Duration) func(Call) (Reply, error) {
	return func(c Call) (Reply, error) {
		conn, err := net.DialTimeout("unix", socket, 5*time.Second)
		if err != nil {
			return Reply{}, err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(wait)); err != nil {
			return Reply{}, err
		}
		if err := json.NewEncoder(conn).Encode(c); err != nil {
			return Reply{}, err
		}
		var r Reply
		err = json.NewDecoder(io.LimitReader(conn, maxLine)).Decode(&r)
		return r, err
	}
}

// Listen makes the agent's socket in dir, which must be a new or existing folder only this user can open.
func Listen(dir string) (net.Listener, string, error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, "", err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, "", err
	}
	if own, ok := st.Sys().(*syscall.Stat_t); !ok || int(own.Uid) != os.Getuid() || !st.IsDir() || st.Mode().Perm() != 0o700 {
		return nil, "", fmt.Errorf("%s must be a folder only you can open", dir)
	}
	path := filepath.Join(dir, "gate.sock")
	l, err := net.Listen("unix", path) // refuses a path that already exists
	if err != nil {
		return nil, "", err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, "", err
	}
	return l, path, nil
}

// Serve answers calls on l with handle until l closes. A caller that hangs up cancels its call, so an
// approval that comes later isn't used.
func Serve(ctx context.Context, l net.Listener, handle func(context.Context, Call) Reply) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			var c Call
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			d := json.NewDecoder(io.LimitReader(conn, maxLine))
			if d.Decode(&c) != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Time{})
			go func() { // ends when the caller hangs up, or when this call is done
				_, _ = io.Copy(io.Discard, conn)
				cancel()
			}()
			_ = json.NewEncoder(conn).Encode(handle(ctx, c))
		}()
	}
}

// readyWait is how long a call waits for the check of how Claude started. Nothing is decided before it.
var readyWait = 10 * time.Second

// Handler answers Claude's calls for one run.
type Handler struct {
	Gate      *Gate
	Inventory func(context.Context) (string, error)
	Notes     func(string)    // Claude's notes for the admin
	Ready     <-chan struct{} // closed once Claude has started as expected; nil means it has
}

func (h *Handler) Handle(ctx context.Context, c Call) Reply {
	if h.Ready != nil {
		select {
		case <-h.Ready:
		case <-ctx.Done():
			return Reply{Error: "Claude hasn't been checked, so this was denied"}
		case <-time.After(readyWait):
			return Reply{Error: "Claude hasn't been checked, so this was denied"}
		}
	}
	var text string
	var err error
	switch c.Name {
	case "approve":
		return Reply{Text: h.approve(ctx, c.Args)}
	case "inventory":
		if h.Inventory == nil {
			return Reply{Error: "inventory isn't available"}
		}
		text, err = h.Inventory(ctx)
	case "submit_plan":
		text, err = h.plan(c.Args)
	default:
		err = errors.New("unknown tool")
	}
	if err != nil {
		return Reply{Error: err.Error()}
	}
	return Reply{Text: text}
}

// approve always answers in the form Claude expects. A yes carries back exactly the input that was decided
// on, so what runs is what was approved.
func (h *Handler) approve(ctx context.Context, raw json.RawMessage) string {
	var in struct {
		Tool  string          `json:"tool_name"`
		Input json.RawMessage `json:"input"`
		Use   string          `json:"tool_use_id"`
	}
	answer := schema{"behavior": "deny"}
	if err := strict(raw, &in); err != nil {
		answer["message"] = "Fleet couldn't read this request, so it was denied"
	} else if err := h.Gate.Decide(ctx, in.Use, in.Tool, in.Input); err != nil {
		answer["message"] = "Denied by Fleet: " + err.Error()
	} else {
		answer = schema{"behavior": "allow", "updatedInput": in.Input}
	}
	out, err := json.Marshal(answer)
	if err != nil {
		return `{"behavior":"deny","message":"Fleet's gate failed, so this was denied"}`
	}
	return string(out)
}

const maxNotes = 8 << 10

// plan takes Claude's notes. Fleet sends them with its own steps once Claude has finished.
func (h *Handler) plan(raw json.RawMessage) (string, error) {
	var in struct {
		Notes string `json:"notes"`
	}
	if _, err := Canonical(raw); err != nil {
		return "", errors.New("the notes aren't in the right form")
	}
	if err := strict(raw, &in); err != nil || strings.TrimSpace(in.Notes) == "" || len(in.Notes) > maxNotes {
		return "", fmt.Errorf("the notes must be text, up to %d bytes", maxNotes)
	}
	if h.Notes == nil {
		return "", errors.New("notes can't be taken now")
	}
	h.Notes(in.Notes)
	return "Fleet has your notes. Stop now: the admin decides what happens next.", nil
}

// plain is JSON without Go's extra escapes, so the admin reads the text as it is.
func plain(v any) (string, error) {
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}
