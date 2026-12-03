package main

import (
	"bytes"
	"strings"
)

// Inline directives for the content-scanning gates (secrets_scan and
// connection_strings).
//
// Those gates read every tracked text file, so the directive has to be
// writable in whatever comment syntax the file has, not just the one of the
// linter that owns a file type. The grammar is the same one the Dockerfile,
// Compose, CSS, HTML and Markdown directives use, parsed by the same function
// (parseGateOverride), and an accepted directive produces the same
// override_accepted finding (overrideAcceptedFinding): info with a reason,
// warning without one.
//
//	<comment opener> l0git: ignore <rule_id>[, <rule_id>…] [reason: free text…]
//
// The opener is one of `#`, `//`, `/*`, `<!--`, `--`. A `*/` or `-->` closes
// the directive on the same line.
//
// Where a directive applies, narrower than compose_lint's six-line lookback on
// purpose, because what it silences is a credential:
//
//   - a directive that shares its line with code (a trailing comment) covers
//     that line only;
//   - a directive alone on its line covers the line immediately below it
//     (and its own line).
//
// Two rules are stricter than the other gates' directives, for the same
// reason:
//
//   - the rule must be named: `*` does not silence a secrets or credential rule,
//     so a credential added to the line later is still reported;
//   - a directive never reaches past the next line, so one comment cannot
//     cover a block.

// contentCommentOpeners are the comment syntaxes a content-gate directive is
// recognised after. Longest first: `<!--` also ends with `--`.
var contentCommentOpeners = []string{"<!--", "/*", "//", "--", "#"}

// contentDirectiveMarker is what a directive starts with after its opener.
const contentDirectiveMarker = "l0git:"

// contentOverrides holds the directives of one file.
//
// own is keyed by the directive's own line; below is keyed by the line under a
// directive that stands alone on its line.
type contentOverrides struct {
	own   map[int]*gateOverride
	below map[int]*gateOverride
}

// collectContentOverrides extracts every content-gate directive from a file.
// Returns nil when the file contains none, which is the common case and costs
// one bytes.Contains.
func collectContentOverrides(data []byte) *contentOverrides {
	if !bytes.Contains(data, []byte(contentDirectiveMarker)) {
		return nil
	}
	out := &contentOverrides{own: map[int]*gateOverride{}, below: map[int]*gateOverride{}}
	src := strings.ReplaceAll(string(data), "\r\n", "\n")
	for i, line := range strings.Split(src, "\n") {
		ov, standalone := parseContentDirective(line)
		if ov == nil {
			continue
		}
		ov.Line = i + 1
		out.own[ov.Line] = ov
		if standalone {
			out.below[ov.Line+1] = ov
		}
	}
	if len(out.own) == 0 {
		return nil
	}
	return out
}

// parseContentDirective returns the first directive on line that follows a
// comment opener, and whether the comment is the only thing on the line.
func parseContentDirective(line string) (*gateOverride, bool) {
	from := 0
	for {
		rel := strings.Index(line[from:], contentDirectiveMarker)
		if rel < 0 {
			return nil, false
		}
		at := from + rel
		from = at + len(contentDirectiveMarker)

		before := strings.TrimRight(line[:at], " \t")
		opener := ""
		for _, o := range contentCommentOpeners {
			if strings.HasSuffix(before, o) {
				opener = o
				break
			}
		}
		if opener == "" {
			continue
		}
		body, after := line[at:], ""
		closer := ""
		switch opener {
		case "/*":
			closer = "*/"
		case "<!--":
			closer = "-->"
		}
		if closer != "" {
			if end := strings.Index(body, closer); end >= 0 {
				body, after = body[:end], body[end+len(closer):]
			}
		}
		ov := parseGateOverride("# " + strings.TrimSpace(body))
		if ov == nil {
			continue
		}
		// `///` (Rust doc comment) and `##` are the same opener repeated.
		prefix := strings.TrimRight(before[:len(before)-len(opener)], "/#")
		standalone := strings.TrimSpace(prefix) == "" && strings.TrimSpace(after) == ""
		return ov, standalone
	}
}

// lookup returns the directive that silences ruleID on line, or nil.
func (c *contentOverrides) lookup(line int, ruleID string) *gateOverride {
	if c == nil {
		return nil
	}
	if ov := c.own[line]; ov.namesRule(ruleID) {
		return ov
	}
	if ov := c.below[line]; ov.namesRule(ruleID) {
		return ov
	}
	return nil
}

// namesRule reports whether the directive names ruleID explicitly. Unlike
// matches, the `*` wildcard does not count: see the comment at the top of
// this file.
func (o *gateOverride) namesRule(ruleID string) bool {
	if o == nil {
		return false
	}
	for _, id := range o.RuleIDs {
		if id == ruleID {
			return true
		}
	}
	return false
}

// contentOverrideFinding is the override_accepted finding for a content-gate
// rule silenced on line. Same formatter, same severities as every other gate.
func contentOverrideFinding(gateID, rel, ruleID string, line int, ov *gateOverride) Finding {
	return overrideAcceptedFinding(gateID, rel, ruleID, dockerfileInstr{Line: line, Override: ov})
}
