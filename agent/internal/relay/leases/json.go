package leases

import "encoding/json"

var jsonUnmarshal = json.Unmarshal

// marshalFlat writes a kind's caps and its lending as one object, as fleet-api.py stored them.
func marshalFlat(max map[string]int, l Lending) ([]byte, error) {
	out := map[string]any{"available": l.Available}
	for k, v := range max {
		out[k] = v
	}
	if l.WhyNot != nil {
		out["why_not"] = *l.WhyNot
	}
	return json.Marshal(out)
}
