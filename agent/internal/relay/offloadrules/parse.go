package offloadrules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// secret is one kind of secret the rules refuse to show for approval. Python's patterns had lookarounds,
// which Go's regexp lacks: noneBefore and noneAfter say that a letter or digit may not touch the match there.
type secret struct {
	re                    *regexp.Regexp
	noneBefore, noneAfter bool
}

var secrets = []secret{
	{regexp.MustCompile(`^-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY`), false, false},
	{regexp.MustCompile(`^(?:AKIA|ASIA)[A-Z0-9]{16}`), true, true},
	{regexp.MustCompile(`^(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60})`), true, false},
	{regexp.MustCompile(`^sk-(?:ant|proj)-[A-Za-z0-9_-]{40}`), true, false},
	{regexp.MustCompile(`^xox[abeprs]-[0-9]{8,}-`), true, false},
	{regexp.MustCompile(`^[sr]k_live_[A-Za-z0-9]{20}`), true, false},
	{regexp.MustCompile(`^npm_[A-Za-z0-9]{36}`), true, true},
}

func alnum(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

// HasSecret says whether text may hold a secret. Every start is tried, as re.search does.
func HasSecret(text string) bool {
	for i := 0; i < len(text); i++ {
		for _, s := range secrets {
			if s.noneBefore && i > 0 && alnum(text[i-1]) {
				continue
			}
			loc := s.re.FindStringIndex(text[i:])
			if loc == nil {
				continue
			}
			// Only patterns of a fixed length check what follows, so the one match found is the only one.
			if end := i + loc[1]; s.noneAfter && end < len(text) && alnum(text[end]) {
				continue
			}
			return true
		}
	}
	return false
}

// Parse is the JSON object in text. It refuses a name used twice, because the admin and the agent could read it
// differently, and anything that may hold a secret, also behind JSON escapes.
func Parse(text any, limit int) map[string]any {
	t, ok := text.(string)
	need(ok, 400, "the text is missing")
	need(len(t) <= limit, 413, "the text is too long")
	need(!HasSecret(t), 422, "it may hold a secret, so it can't be shown for approval")
	if err := noDuplicateNames(t); err != nil {
		panic(&Problem{400, "the text isn't valid JSON"})
	}
	v, err := Decode([]byte(t))
	if err != nil {
		panic(&Problem{400, "the text isn't valid JSON"})
	}
	m, ok := v.(map[string]any)
	need(ok, 400, "the text isn't a JSON object")
	for _, s := range stringsIn(m) {
		need(!HasSecret(s), 422, "it may hold a secret, so it can't be shown for approval")
	}
	return m
}

// Decode is JSON as Python's json.loads reads it: an integer literal is an int, any other number a float64.
// The rules tell them apart where Python's do (a port must be an int, not 2224.0).
func Decode(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("more after the JSON value")
	}
	return numbers(v), nil
}

func numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		s := string(x)
		if !strings.ContainsAny(s, ".eE") {
			if n, err := strconv.ParseInt(s, 10, 0); err == nil {
				return int(n)
			}
		}
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, e := range x {
			x[k] = numbers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = numbers(e)
		}
	}
	return v
}

// noDuplicateNames walks text's tokens and fails on an object with a name twice.
func noDuplicateNames(text string) error {
	d := json.NewDecoder(strings.NewReader(text))
	type frame struct {
		object bool
		names  map[string]bool
		key    bool // the next token in an object is a name
	}
	var stack []*frame
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.key {
			if delim, ok := tok.(json.Delim); ok && delim == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			name := tok.(string)
			if top.names[name] {
				return fmt.Errorf("%q is used twice", name)
			}
			top.names[name], top.key = true, false
			continue
		}
		if top != nil && top.object {
			top.key = true // this token is the value
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, names: map[string]bool{}, key: true})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
	}
}

func stringsIn(v any) []string {
	var out []string
	switch x := v.(type) {
	case string:
		out = append(out, x)
	case map[string]any:
		for k, val := range x {
			out = append(out, k)
			out = append(out, stringsIn(val)...)
		}
	case []any:
		for _, val := range x {
			out = append(out, stringsIn(val)...)
		}
	}
	return out
}

// PyDumps writes v as Python's json.dumps did by default (", " and ": " between items, non-ASCII escaped), for
// the size limits fleet-api.py measured that way. Whole numbers are written without a fraction.
func PyDumps(v any) string {
	var b bytes.Buffer
	pyDump(&b, v)
	return b.String()
}

func pyDump(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e16 {
			b.WriteString(strconv.FormatFloat(x, 'f', 1, 64)) // Python writes 2224.0
		} else {
			b.WriteString(strconv.FormatFloat(x, 'g', -1, 64))
		}
	case string:
		pyString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			pyDump(b, e)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(", ")
			}
			pyString(b, k)
			b.WriteString(": ")
			pyDump(b, x[k])
		}
		b.WriteByte('}')
	}
}

func pyString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20 || r > 0x7f:
			if r > 0xffff {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(b, `\u%04x\u%04x`, r1, r2)
			} else {
				fmt.Fprintf(b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}
