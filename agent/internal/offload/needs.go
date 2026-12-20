package offload

import (
	"regexp"
	"strings"
)

// NeedsYou is how Fleet's checks end when everything passed, but the follower has things only a person there
// can do, such as installing Xcode. Jobs that don't use them run, so the run finishes, and says what they are.
type NeedsYou struct {
	// What is the names on one line, then a line for each with what to do.
	What string
}

func (n *NeedsYou) Error() string { return "the follower needs someone: " + n.What }

var needsRow = regexp.MustCompile(`^(\S.*?)\s+needs you\s+(\S.*)$`)

// needsYou reads what `offload setup --on follower` printed. ok is true only when it ended by saying that the
// follower needs a person, and nothing else is wrong: a missing tool, or an error, ends another way.
func needsYou(out string, code int, follower string) (what string, ok bool) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := strings.Fields(lines[len(lines)-1])
	if code != 1 || len(last) < 4 || last[0] != "offload:" || last[1] != "setup" || last[2] != follower || last[3] != "needs-you" {
		return "", false
	}
	var names, rows []string
	for _, line := range lines[:len(lines)-1] {
		m := needsRow.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if m[1] != "on that mac" { // the command that does some of the others, not a thing of its own
			names = append(names, m[1])
		}
		rows = append(rows, m[1]+": "+m[2])
	}
	if len(names) == 0 {
		return strings.Join(last[4:], " "), true
	}
	return strings.Join(names, ", ") + "\n" + strings.Join(rows, "\n"), true
}
