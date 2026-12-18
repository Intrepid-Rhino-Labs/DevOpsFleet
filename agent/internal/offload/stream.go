package offload

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

const maxLine = 16 << 20

// Outcome is how a Claude run ended, from its own output.
type Outcome struct {
	OK  bool
	Why string
	// Said is Claude's own words when it ended with an error, such as "Not logged in · Please run /login":
	// one line, cut to a few hundred characters.
	Said string
	Cost float64 // Claude's own estimate, in dollars
}

// Init is what Claude says about itself when it starts.
type Init struct {
	Version string   `json:"claude_code_version"`
	Mode    string   `json:"permissionMode"`
	Sandbox *bool    `json:"sandbox_enabled"`
	Tools   []string `json:"tools"`
	Servers []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	} `json:"mcp_servers"`
}

// Follow reads Claude's stream-json output to its end. start checks how Claude started, before anything
// else is read: if it refuses, or Claude does anything first, Follow stops.
//
// The outcome is only how Claude's run ended. Claude only looks, so it never shows that anything worked.
func Follow(out io.Reader, start func(Init) error) (Outcome, error) {
	lines := bufio.NewScanner(out)
	lines.Buffer(make([]byte, 64<<10), maxLine)
	var end *Outcome
	started := false
	for lines.Scan() {
		var m struct {
			Type    string  `json:"type"`
			Subtype string  `json:"subtype"`
			IsError *bool   `json:"is_error"`
			Result  string  `json:"result"`
			Parent  any     `json:"parent_tool_use_id"`
			Cost    float64 `json:"total_cost_usd"`
			Message struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(lines.Bytes(), &m) != nil {
			continue // not an event, so it can't be a result
		}
		if m.Type == "system" && m.Subtype == "init" {
			var init Init
			if started || json.Unmarshal(lines.Bytes(), &init) != nil {
				return Outcome{}, errors.New("Claude started in a way Fleet doesn't know")
			}
			if err := start(init); err != nil {
				return Outcome{}, err
			}
			started = true
		} else if !started && m.Type != "system" {
			return Outcome{}, errors.New("Claude didn't say how it started")
		}
		switch m.Type {
		case "result":
			end = &Outcome{OK: m.Subtype == "success" && m.IsError != nil && !*m.IsError, Why: m.Subtype, Cost: m.Cost}
			if !end.OK {
				end.Said = oneLine(m.Result, 300)
			}
		}
	}
	if err := lines.Err(); err != nil {
		return Outcome{}, err
	}
	if end == nil {
		return Outcome{}, errors.New("Claude stopped without a result")
	}
	return *end, nil
}

// oneLine is s on one line, at most n bytes, cut at a character boundary.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
