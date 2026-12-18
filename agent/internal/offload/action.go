// Package offload sets up offload pairs on this Mac: it runs Claude, and decides whether each thing
// Claude wants to do may happen.
package offload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Digest covers everything that says what's being approved. The relay works it out the same way
// (digest in web/offload_setup.py): each part's length comes first, so parts can't be shifted into
// each other.
func Digest(kind, run, machine, request, text string) string {
	h := sha256.New()
	for _, part := range []string{"fleet-offload-1", kind, run, machine, request, text} {
		fmt.Fprintf(h, "%d:", len(part))
		io.WriteString(h, part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Action is one thing Claude wants to do, as the admin sees it.
type Action struct {
	Tool   string          `json:"tool"`
	Input  json.RawMessage `json:"input"`
	Cwd    string          `json:"cwd"`
	Reason string          `json:"reason"`
}

const maxDepth = 32

// Canonical is the one form of a JSON object: names sorted, no spare space, numbers as written. Claude
// can send the same input with its names in another order, so inputs are compared in this form. A
// name used twice, text that isn't UTF-8 and anything after the object are refused, because two
// programs could read them differently.
func Canonical(raw []byte) (string, error) {
	if !utf8.Valid(raw) {
		return "", errors.New("not valid UTF-8")
	}
	if loneSurrogate(raw) {
		return "", errors.New("has half of a character")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := value(d, 0)
	if err != nil {
		return "", err
	}
	if _, err := d.Token(); err != io.EOF {
		return "", errors.New("has more after the object")
	}
	if _, ok := v.(map[string]any); !ok {
		return "", errors.New("not an object")
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out) // sorts names
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return "", err
	}
	return string(bytes.TrimSuffix(out.Bytes(), []byte("\n"))), nil
}

func value(d *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("too deep")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		out := map[string]any{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			name, ok := k.(string)
			if !ok {
				return nil, errors.New("a name isn't text")
			}
			if _, again := out[name]; again {
				return nil, fmt.Errorf("%q is used twice", name)
			}
			if out[name], err = value(d, depth+1); err != nil {
				return nil, err
			}
		}
		_, err := d.Token()
		return out, err
	case json.Delim('['):
		out := []any{}
		for d.More() {
			v, err := value(d, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		_, err := d.Token()
		return out, err
	}
	return t, nil
}

// loneSurrogate says whether raw has a \u escape for half of a character. Go would quietly change it
// to another character, so what ran could differ from what was shown.
func loneSurrogate(raw []byte) bool {
	unit := func(i int) (rune, bool) {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return 0, false
		}
		var b [2]byte
		if _, err := hex.Decode(b[:], raw[i+2:i+6]); err != nil {
			return 0, false
		}
		return rune(b[0])<<8 | rune(b[1]), true
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		u, ok := unit(i)
		switch {
		case !ok:
			i++ // skip the escaped character, such as the second backslash of \\
		case u >= 0xD800 && u < 0xDC00:
			if low, ok := unit(i + 6); !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 11
		case u >= 0xDC00 && u <= 0xDFFF:
			return true
		default:
			i += 5
		}
	}
	return false
}
