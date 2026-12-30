package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// network_scan ranks each match by what it actually is, not by raw regex
// hit, so the warning/info split stays meaningful even when the same regex
// matches several flavours of address.

// IPv4 literal: four 1-3-digit octets, dots between. We validate octet
// ranges in classifyIPv4: the regex itself is intentionally loose so
// "999.0.0.0" becomes a non-match downstream rather than a match nobody
// asked for.
var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// IPv4 CIDR: same regex with /N appended (N up to 32).
var cidrRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/(?:3[0-2]|[12]?\d)\b`)

// ASN reference: "AS" + up to 7 digits. Bare numbers are too noisy.
var asnRe = regexp.MustCompile(`\bAS[0-9]{1,7}\b`)

// Documentation ranges that should not trigger a warning:
//   - RFC 5737 TEST-NET-1/2/3: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
//   - RFC 2544 benchmarking: 198.18.0.0/15 (TEST-NET-2 per IANA)
//   - IANA MCAST-TEST-NET: 233.252.0.0/24
//   - RFC 6598 shared address space (CGNAT): 100.64.0.0/10
//
// specialPurposeNets are the IANA IPv4 Special-Purpose Address Registry
// entries that are NOT globally reachable and are not already covered by the
// stdlib predicates (private, loopback, link-local, multicast) or by docNets.
// They are reported under the "reserved" category at info, like 240.0.0.0/4.
//
// The public-repo sweep found `192.0.0.0/24` classified as a public address
// at warning: in an SSRF blocklist, commented `# IETF protocol assignments`.
// SSRF and egress blocklists are exactly where these ranges appear in real
// code, so misclassifying them turned the most defensive file in a project
// into its noisiest.
//
//   - 0.0.0.0/8       "this network" (RFC 791); 0.0.0.0 itself is handled as
//     unspecified before this list is consulted
//   - 192.0.0.0/24    IETF protocol assignments (RFC 6890), incl. DS-Lite
//   - 192.88.99.0/24  deprecated 6to4 relay anycast (RFC 7526)
var specialPurposeNets = mustParseNets(
	"0.0.0.0/8",
	"192.0.0.0/24",
	"192.88.99.0/24",
)

var docNets = mustParseNets(
	"192.0.2.0/24",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"198.18.0.0/15",
	"233.252.0.0/24",
	"100.64.0.0/10",
)

func mustParseNets(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// networkScanOptions extends the shared scan options with network_scan knobs.
type networkScanOptions struct {
	scanOptions
	// ReportLoopback opts IN to loopback findings (127.0.0.0/8, ::1). Off by
	// default: a loopback literal is a local-dev default, never a security
	// concern, and was the single largest info-noise category. The
	// unspecified address (0.0.0.0) is reported only under ReportUnspecified.
	ReportLoopback *bool `json:"report_loopback,omitempty"`

	// ReportUnspecified opts IN to findings for the unspecified address
	// (0.0.0.0, ::). Off by default for the same reason loopback is: inside
	// a container, `--host 0.0.0.0` is the ONLY correct bind, so the literal
	// is a deployment fact rather than a violation, and the gate cannot see
	// enough to tell the two apart. It was the second-largest info-noise
	// category on a 220-repository sweep (1,146 findings, none actionable).
	// Turn it on for projects that run services directly on a public host.
	ReportUnspecified *bool `json:"report_unspecified,omitempty"`

	// ReportDocPlaceholders opts IN to doc-placeholder findings: sequential or
	// repeated octets (1.2.3.4, 100.1.2.3, 2.2.2.2) and invented networks
	// (1.2.3.0/24). Off by default: the gate itself classifies them as
	// stand-ins, and on the author's own repositories they were examples in
	// tests and docs every time. Unlike the RFC 5737 doc-ranges, which are
	// always dropped, these ranges may really be allocated, so this knob
	// brings them back for projects that want that double-check.
	ReportDocPlaceholders *bool `json:"report_doc_placeholders,omitempty"`
}

func parseNetworkOptions(opts json.RawMessage) networkScanOptions {
	var o networkScanOptions
	if len(opts) > 0 {
		_ = json.Unmarshal(opts, &o)
	}
	o.scanOptions = parseScanOptions(opts)
	return o
}

func checkNetworkScan(ctx context.Context, root string, opts json.RawMessage) ([]Finding, error) {
	if skip, stop := requireGitRepo(root, "network_scan",
		"Initialize git or run gates from inside a clone: this gate scans tracked files only."); stop {
		return skip, nil
	}
	files, err := gitLsFiles(ctx, root)
	if err != nil {
		return []Finding{{
			Severity: SeverityWarning,
			Title:    "network_scan failed",
			Message:  fmt.Sprintf("Could not enumerate tracked files: %v", err),
			FilePath: ".git",
		}}, nil
	}

	scan := parseNetworkOptions(opts)
	reportLoopback := scan.ReportLoopback != nil && *scan.ReportLoopback
	reportUnspecified := scan.ReportUnspecified != nil && *scan.ReportUnspecified
	reportPlaceholders := scan.ReportDocPlaceholders != nil && *scan.ReportDocPlaceholders
	// Test code is skipped under the same knob that already skips test FILES
	// (*_test.rs, tests/, …) for every content gate: skip_default_fixture_paths.
	skipTestCode := skipEnabled(scan.SkipDefaultFixturePaths)

	type fileHit struct {
		rel string
		doc bool
		networkHit
	}
	hits := []fileHit{}
	for _, rel := range files {
		if scan.shouldSkipContent(rel) || isVersionPinLockfile(rel) {
			continue
		}
		// Changelog / release-note files routinely describe IP-related behaviour
		// of the project itself ("added RFC 6598 100.64.0.0/10 to docNets") so
		// every entry would be a self-referential FP. Skip the canonical names.
		if isChangelogBasename(filepath.Base(rel)) {
			continue
		}
		// Licence texts are verbatim boilerplate nobody edits.
		if isLicenseBasename(filepath.Base(rel)) {
			continue
		}
		// Detection-rule files carry the address / URL as the rule's payload.
		if isDetectionRuleFile(rel) {
			continue
		}
		abs := filepath.Join(root, rel)
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Size() > secretsMaxFileSize {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		if isBinary(data) {
			continue
		}
		// A file whose lines are overwhelmingly bare literals is a list whose
		// payload IS those literals: a blocklist, a Tor exit dump, a cache of
		// resolved hosts, a scan-target dump, so every line is a self-evident
		// FP. This catches the .txt/line-oriented lists that the
		// extension-based isDefaultDataFile (.csv/.jsonl/…) does not.
		//
		// Both item shapes count: a bare address per line, and a bare
		// scheme-and-host token per line. connection_strings already
		// recognised the second form via the same exact per-line test;
		// network_scan saw only the first and reported one finding per line of
		// the same file. Honours the same knob.
		if skipEnabled(scan.SkipDefaultDataFiles) &&
			(looksLikeAddressList(data) || looksLikeURLList(data)) {
			continue
		}

		// Rust keeps unit tests in the source file, inside `#[cfg(test)]`
		// modules. Their addresses are fixtures exactly like the ones in a
		// tests/ file, which this gate already skips; on proxxx they were 122
		// of 170 findings. Only the item the attribute applies to is skipped:
		// code after its closing brace is scanned as usual.
		var testLines []bool
		if skipTestCode && strings.EqualFold(filepath.Ext(rel), ".rs") {
			testLines = rustTestLines(data)
		}

		prose := isProseFile(rel)
		doc := isNetworkDocFile(rel)
		line := 1
		start := 0
		emit := func(content []byte, lineNum int) {
			if lineNum < len(testLines) && testLines[lineNum] {
				return
			}
			for _, h := range scanNetworkLineHits(rel, lineNum, content, reportLoopback, reportUnspecified, prose) {
				if h.cat == "doc-placeholder" && !reportPlaceholders {
					continue
				}
				hits = append(hits, fileHit{rel: rel, doc: doc, networkHit: h})
			}
		}
		for i := 0; i < len(data); i++ {
			if data[i] == '\n' {
				emit(data[start:i], line)
				line++
				start = i + 1
			}
		}
		if start < len(data) {
			emit(data[start:], line)
		}
	}

	// A private or link-local address in documentation is usually an example
	// (`10.0.0.10` in a config walkthrough, `169.254.0.0/16` explaining a
	// filter). It is reported only when the same literal is ALSO in another
	// file this gate scans: a second doc page, or a source / config file
	// outside test code (where it is a default someone will deploy). Same
	// literal means the same text as written: `10.0.0.1` matches `10.0.0.1`,
	// not `10.0.0.0/8`.
	filesOf := map[string]map[string]bool{}
	for _, h := range hits {
		if !docRuledCategory(h.cat) {
			continue
		}
		if filesOf[h.text] == nil {
			filesOf[h.text] = map[string]bool{}
		}
		filesOf[h.text][h.rel] = true
	}
	out := []Finding{}
	for _, h := range hits {
		if h.doc && docRuledCategory(h.cat) && len(filesOf[h.text]) < 2 {
			continue
		}
		out = append(out, h.finding)
	}
	return out, nil
}

// docRuledCategory names the categories the documentation rule applies to:
// addresses that cannot be reached from outside the network they belong to.
// CGNAT (100.64.0.0/10) is a doc-range and never reported; loopback is
// opt-in through report_loopback and, once opted in, reported everywhere.
func docRuledCategory(cat string) bool {
	return cat == "private" || cat == "link-local"
}

// docMarkupExtensions are the formats isNetworkDocFile counts as
// documentation. Narrower than proseExtensions on purpose: a .txt file is as
// often an inventory or a hosts list as it is prose.
var docMarkupExtensions = map[string]bool{
	".md": true, ".markdown": true, ".mdx": true,
	".rst": true, ".adoc": true, ".asciidoc": true,
}

// isNetworkDocFile reports whether rel is documentation for the private-address
// rule: a Markdown, reStructuredText or AsciiDoc file anywhere, or any file
// under a directory named docs/.
func isNetworkDocFile(rel string) bool {
	if docMarkupExtensions[strings.ToLower(filepath.Ext(rel))] {
		return true
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, p := range parts[:len(parts)-1] {
		if strings.EqualFold(p, "docs") {
			return true
		}
	}
	return false
}

// networkHit is one finding plus what the gate-level rules need to know about
// it: the literal as written and its category.
type networkHit struct {
	finding Finding
	text    string
	cat     string
}

// scanNetworkLine is scanNetworkLineHits without the metadata.
func scanNetworkLine(rel string, lineNum int, content []byte, reportLoopback, reportUnspecified, prose bool) []Finding {
	hits := scanNetworkLineHits(rel, lineNum, content, reportLoopback, reportUnspecified, prose)
	out := make([]Finding, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.finding)
	}
	return out
}

// scanNetworkLine runs every regex against one line and turns matches into
// findings. CIDR is checked first so "10.0.0.0/8" doesn't double-fire as a
// CIDR + bare IPv4.
//
// Doc-range hits (RFC 5737/2544/6598, MCAST-TEST-NET) are suppressed: the
// category itself means "intended for documentation/testing", so emitting a
// finding only generates noise: the maintainer already declared this is
// not a real address by picking that range. doc-placeholder hits ARE returned
// here; checkNetworkScan drops them unless report_doc_placeholders is set.
func scanNetworkLineHits(rel string, lineNum int, content []byte, reportLoopback, reportUnspecified, prose bool) []networkHit {
	out := []networkHit{}
	// Inline SVG geometry attributes carry packed decimal coordinates
	// ("d=\"M8 0C3.58 0 0 3.58 0 8c0 3.54 …\"") in which `1.23.82.72` is
	// three numbers, not an address. Blank the attribute values before any
	// regex runs: this was, by a wide margin, the single largest source of
	// false "public IPv4" warnings across real repositories.
	content = stripSvgGeometry(content)
	// The same packed geometry also travels outside an attribute: a path built
	// in a Python or JS string (audiolibri's generate_pages.py writes
	// `'… .67-.21 2.2.82.64-.18 …'`). Its signature is a number glued to a
	// negative fraction, `7-.21`, which no address, version or date contains.
	packedPath := len(packedPathRe.FindAllIndex(content, 3)) >= 2
	cidrSpans := map[string]bool{}
	// suppressed reports whether a classified category should be dropped:
	// doc-ranges are always noise, and loopback is opt-in.
	suppressed := func(cat string) bool {
		switch cat {
		case "doc-range":
			return true
		case "loopback":
			return !reportLoopback
		case "unspecified":
			return !reportUnspecified
		}
		return false
	}

	for _, m := range cidrRe.FindAll(content, -1) {
		text := string(m)
		cidrSpans[text] = true
		ipPart := text[:strings.Index(text, "/")]
		ip := net.ParseIP(ipPart)
		if ip == nil || ip.To4() == nil {
			continue
		}
		bits, _ := strconv.Atoi(text[strings.Index(text, "/")+1:])
		sev, cat := classifyCIDR(ip, bits)
		if suppressed(cat) {
			continue
		}
		out = append(out, networkHit{networkFinding(rel, lineNum, "cidr", text, sev, cat), text, cat})
	}

	for _, idx := range ipv4Re.FindAllIndex(content, -1) {
		text := string(content[idx[0]:idx[1]])
		// Skip if this match is the IP-portion of a CIDR we already
		// emitted (e.g. "10.0.0.0/8" → don't also flag "10.0.0.0").
		if cidrAlreadyCoveredAtSameLine(text, cidrSpans) {
			continue
		}
		// A four-component version is byte-identical to a dotted quad, so
		// only the surrounding text can tell them apart: `Chrome/120.0.0.0`,
		// `brotlicffi==1.2.0.1`, `version="0.0.1.0"`.
		if looksLikeVersionLiteral(content, idx[0], idx[1]) {
			continue
		}
		// …and the same goes for a section number: `RFC 6749 §4.1.2.1`.
		if looksLikeSectionNumber(content, idx[0], idx[1]) {
			continue
		}
		if packedPath && !quotedAlone(content, idx[0], idx[1]) {
			continue
		}
		ip := net.ParseIP(text)
		if ip == nil || ip.To4() == nil {
			continue
		}
		// An object identifier of the X.500 / X.509 arcs is four small
		// numbers too: `"2.5.4.6": "countryName"` in every certificate parser.
		if isWellKnownOID(ip) {
			continue
		}
		// A reverse-DNS name spells its address backwards:
		// `33.2.0.192.in-addr.arpa` is 192.0.2.33. Classify the address it
		// names; an ip6.arpa name is nibbles, not an IPv4 address at all.
		switch reverseZoneAfter(content, idx[1]) {
		case "ip6":
			continue
		case "in-addr":
			ip = reverseIPv4(ip)
		}
		sev, cat := classifyIPv4(ip)
		if suppressed(cat) {
			continue
		}
		out = append(out, networkHit{networkFinding(rel, lineNum, "ipv4", text, sev, cat), text, cat})
	}

	// An ASN written in prose ("| Cloudflare | ~19% | 310+ | AS13335 |",
	// "traffic flows from Verizon (AS701) to China Telecom (AS4134)") is
	// describing routing, not wiring it. Only a config or source file can
	// actually pin a project to an ASN.
	if prose {
		return out
	}
	for _, m := range asnRe.FindAll(content, -1) {
		text := string(m)
		// Trim "AS" prefix and validate.
		num, err := strconv.Atoi(text[2:])
		if err != nil || num <= 0 {
			continue
		}
		out = append(out, networkHit{Finding{
			Severity: SeverityInfo,
			Title:    "Hardcoded ASN reference",
			Message:  fmt.Sprintf("ASN %s referenced in %s:%d. Routing-policy literals are usually fine but worth knowing.", text, rel, lineNum),
			FilePath: fmt.Sprintf("%s:%d:asn", rel, lineNum),
		}, text, "asn"})
	}
	return out
}

// looksLikeAddressList reports whether data is a line-oriented list of bare
// IP / CIDR literals (a blocklist, allowlist, resolver cache, …) rather than
// source that happens to mention an address. Detection is exact: a line
// qualifies only when, after stripping an inline comment and surrounding
// whitespace, it parses as a single IP or CIDR, so "server 1.2.3.4:80;" or
// "1.2.3.4 hostname" (multi-token) and "999.0.0.0" (invalid) never count.
func looksLikeAddressList(data []byte) bool {
	return looksLikeListFile(data, isBareAddress)
}

// stripInlineComment removes a trailing comment introduced by '#' or ';'
// (the comment markers blocklist formats use). IP/CIDR literals contain
// neither character, so this never truncates a real address.
func stripInlineComment(line string) string {
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		return line[:i]
	}
	return line
}

// isBareAddress reports whether s (after stripping an inline comment) is
// exactly one IP (v4 or v6) or CIDR.
func isBareAddress(s string) bool {
	s = strings.TrimSpace(stripInlineComment(s))
	if net.ParseIP(s) != nil {
		return true
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}
	return false
}

func cidrAlreadyCoveredAtSameLine(ipText string, cidrs map[string]bool) bool {
	for c := range cidrs {
		if strings.HasPrefix(c, ipText+"/") {
			return true
		}
	}
	return false
}

// classifyIPv4 returns (severity, category) for a parsed IPv4 address.
func classifyIPv4(ip net.IP) (string, string) {
	if ip.IsLoopback() {
		return SeverityInfo, "loopback"
	}
	// N.0.0.127 is 127.0.0.N reversed: the name a DNSBL is queried with
	// (RFC 5782 section 5: every list answers for 127.0.0.2 and never for
	// 127.0.0.1, so a self-test asks for `2.0.0.127.<zone>`). certmate keeps
	// both as constants. A loopback address, read the way the protocol writes it.
	if v4 := ip.To4(); v4 != nil && v4[3] == 127 && v4[1] == 0 && v4[2] == 0 && v4[0] != 0 {
		return SeverityInfo, "loopback"
	}
	if ip.IsUnspecified() {
		return SeverityInfo, "unspecified"
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return SeverityInfo, "link-local"
	}
	for _, n := range docNets {
		if n.Contains(ip) {
			return SeverityInfo, "doc-range"
		}
	}
	for _, n := range specialPurposeNets {
		if n.Contains(ip) {
			return SeverityInfo, "reserved"
		}
	}
	if ip.IsPrivate() {
		return SeverityInfo, "private"
	}
	// Octets that count 1,2,3,4 or 4,3,2,1 are the universal stand-in
	// address of technical writing. No allocation is ever laid out that way.
	//
	// Its own category, NOT "doc-range": doc-range is dropped outright by
	// scanNetworkLine, and unlike 192.0.2.0/24 these addresses are really
	// allocated and routable: the author only conventionally treats them as
	// fictional. The gate drops them by default and reports them at info
	// under report_doc_placeholders, which no option can do for doc-range.
	if isSequentialOctets(ip) {
		return SeverityInfo, "doc-placeholder"
	}
	// A public resolver constant (8.8.8.8, 1.1.1.1, 9.9.9.9, …) is a
	// deliberate, globally-anycast choice, not "infrastructure this project
	// accidentally pinned itself to". Worth seeing, never worth a warning.
	if publicResolvers[ip.String()] {
		return SeverityInfo, "public-resolver"
	}
	if wellKnownServices[ip.String()] {
		return SeverityInfo, "well-known-service"
	}
	// Checked AFTER the resolvers on purpose: 1.1.1.1, 8.8.8.8, 9.9.9.9 and
	// 4.2.2.2 are repeated-octet addresses too, and they are real resolvers,
	// not stand-ins.
	if isSyntheticOctets(ip) {
		return SeverityInfo, "doc-placeholder"
	}
	if ip.Equal(net.IPv4bcast) {
		return SeverityInfo, "broadcast"
	}
	if ip.IsMulticast() {
		return SeverityInfo, "multicast"
	}
	if v4 := ip.To4(); v4 != nil && v4[0] >= 240 {
		// 240.0.0.0/4: reserved for future use, never routed.
		return SeverityInfo, "reserved"
	}
	return SeverityWarning, "public"
}

// classifyCIDR classifies `ip/bits`. A network is classified by its address like
// a host, with two refinements that only apply to a /24 or narrower: a prefix
// that wide names ONE network, not a region of the internet:
//
//   - a resolver provider's own prefix (1.1.1.0/24 holds 1.1.1.1; 8.8.8.0/24
//     holds 8.8.8.8) is the same deliberate choice as the resolver itself;
//   - a network address laid out the way people invent one (1.2.3.0/24,
//     3.3.3.0/24, 3.2.1.0/24) is a stand-in. isSyntheticOctets cannot say so
//     because it needs a non-zero last octet, which a network address never has.
//
// Wide prefixes (1.0.0.0/8, 8.8.0.0/16) and anything else stay as classifyIPv4
// says: warning for a public range.
func classifyCIDR(ip net.IP, bits int) (string, string) {
	sev, cat := classifyIPv4(ip)
	if cat != "public" || bits < 24 || bits > 30 {
		return sev, cat
	}
	_, n, err := net.ParseCIDR(ip.String() + "/" + strconv.Itoa(bits))
	if err != nil {
		return sev, cat
	}
	for r := range publicResolvers {
		if n.Contains(net.ParseIP(r)) {
			return SeverityInfo, "public-resolver"
		}
	}
	if v4 := ip.To4(); v4 != nil && v4[3] == 0 && isSyntheticNetwork(v4) {
		return SeverityInfo, "doc-placeholder"
	}
	return sev, cat
}

// isSyntheticNetwork reports whether the first three octets of a network address
// are all equal (2.2.2.0, 3.3.3.0) or a run with a step of 1, either way
// (1.2.3.0, 3.2.1.0, 5.6.7.0), AND every one of them is a single digit.
//
// That is stricter than the host rules, on purpose. A host needs four octets in
// the pattern; a network address has only three to show, and with larger numbers
// the same shape is a real prefix (23.23.23.0/24 is Amazon, 52.53.54.0/24 is AWS,
// 20.21.22.0/24 and 12.13.14.0/24 are allocations): found by review. People
// invent networks out of 1-9, and that is what the sweep found.
func isSyntheticNetwork(v4 net.IP) bool {
	a, b, c := int(v4[0]), int(v4[1]), int(v4[2])
	if a > 9 || b > 9 || c > 9 {
		return false
	}
	if a == b && b == c {
		return true
	}
	return (b == a+1 && c == b+1) || (b == a-1 && c == b-1)
}

func networkFinding(rel string, lineNum int, kind, text, severity, category string) Finding {
	return Finding{
		Severity: severity,
		Title:    fmt.Sprintf("%s address (%s)", kindLabel(kind), category),
		Message:  fmt.Sprintf("%s %s found in %s:%d (%s). %s", kindLabel(kind), text, rel, lineNum, category, networkAdvice(category)),
		FilePath: fmt.Sprintf("%s:%d:%s_%s", rel, lineNum, kind, category),
	}
}

func kindLabel(kind string) string {
	switch kind {
	case "cidr":
		return "CIDR"
	default:
		return "IPv4"
	}
}

// isChangelogBasename returns true for the canonical release-notes filenames
// (any case). These files describe what the project does, including network
// behaviour, so addresses listed inside are descriptive rather than wired.
func isChangelogBasename(name string) bool {
	switch strings.ToLower(name) {
	case "changelog.md", "changelog", "changelog.txt", "changelog.rst",
		"history.md", "history", "history.txt", "history.rst",
		"releases.md", "releases", "releases.txt",
		"release-notes.md", "release_notes.md", "releasenotes.md",
		"changes.md", "changes", "changes.txt", "news.md", "news":
		return true
	}
	return false
}

func networkAdvice(category string) string {
	switch category {
	case "public":
		return "Hardcoding a public address into source ties the project to fixed infrastructure: consider config/env."
	case "private":
		return "Private RFC1918 ranges in source are usually intentional but easy to leak into production by accident."
	case "loopback":
		return "Loopback literals are typical of local-dev defaults; flag is informational."
	case "doc-range":
		return "RFC 5737 documentation range: fine if used in examples."
	case "link-local":
		return "Link-local address: usually a transient identifier; review the context."
	case "unspecified":
		return "0.0.0.0 / similar: review the surrounding bind/listen logic."
	case "public-resolver":
		return "Well-known public DNS resolver: an intentional constant, not accidental infrastructure coupling."
	case "well-known-service":
		return "Address a provider documents as fixed (a DNS root server, a SafeSearch VIP, Azure's WireServer): an intentional constant."
	case "doc-placeholder":
		return "Octets in a run or all alike (1.2.3.4, 100.1.2.3, 2.2.2.2) are the conventional stand-in, but the range may really be allocated, so double-check it is an example."
	case "broadcast":
		return "Limited-broadcast address: a protocol constant, not a host."
	case "multicast":
		return "Multicast group address: a protocol constant, not a host."
	case "reserved":
		return "240.0.0.0/4 is reserved and never routed: almost certainly a sentinel value."
	}
	return ""
}

// =============================================================================
// false-positive suppression helpers
// =============================================================================

// svgGeometryRe matches an SVG geometry attribute together with its
// double-quoted value. These attributes hold packed coordinate data: SVG
// lets `1.5.5` mean "1.5 then 0.5", so a path routinely contains runs that
// are byte-for-byte valid dotted quads (`2.2.82.64`, `1.23.82.72`).
//
// Deliberately requires the HTML/JSX attribute form with no spaces around
// `=`, so a Python assignment `d = "10.0.0.1"` is untouched.
var svgGeometryRe = regexp.MustCompile(`(?i)\b(?:d|viewBox|points|transform|patternTransform|gradientTransform|preserveAspectRatio)="[^"]*"`)

// stripSvgGeometry blanks the value of every SVG geometry attribute on the
// line, preserving length so byte offsets stay meaningful for callers that
// use them. Returns the input untouched when there is nothing to strip.
func stripSvgGeometry(content []byte) []byte {
	locs := svgGeometryRe.FindAllIndex(content, -1)
	if len(locs) == 0 {
		return content
	}
	out := make([]byte, len(content))
	copy(out, content)
	for _, loc := range locs {
		for i := loc[0]; i < loc[1]; i++ {
			out[i] = ' '
		}
	}
	return out
}

// versionContextRe matches the text that can immediately precede a version
// number. Checked against the (lower-cased) tail of the bytes before a match:
//
//	Chrome/120.0.0.0        product/version in a User-Agent
//	brotlicffi==1.2.0.1     dependency pin
//	version="0.0.1.0"       manifest attribute
//	v1.2.3.4                tag / release name
//
// Every alternative here was narrowed against real false NEGATIVES found on
// a 220-repository sweep:
//
//   - a bare `@` was dropped: `ssh root@192.168.0.136` is far more common
//     than an npm `pkg@1.2.3.4`, and it silenced real hardcoded hosts.
//   - the comparison form forbids a following quote and requires an
//     identifier character before the operator, so JavaScript's
//     `h === '169.254.169.254'` stays a comparison against an address.
//   - the product/version form requires the product token to START at a
//     non-path character, so a URL path segment (`https://api.acme.com/1.2.3.4`)
//     never qualifies.
var versionContextRe = regexp.MustCompile(`(?:version|revision|build|release)\s*[:=]\s*["']?$` +
	`|[a-z0-9_)\]]\s*[=~^<>!]=\s*$` +
	`|[^./a-z0-9][a-z][a-z0-9_.-]*/$` +
	`|[\s"'(\[,=:]v$` +
	`|^v$` +
	// an image reference's tag: `clickhouse/clickhouse-server:26.12.6.9`.
	// The repository part must hold a `/` and no `//` or `@`, so
	// `http://host:` and `user@host:` never qualify.
	`|(?:^|[\s"'(=])[a-z0-9][a-z0-9_.-]*(?:/[a-z0-9][a-z0-9_.-]*)+:$`)

// versionLookback is how far behind a match we inspect for version context.
// Long enough for `"software_version": "` and short enough that unrelated
// text on the line cannot reach the match.
const versionLookback = 24

// looksLikeVersionLiteral reports whether the dotted quad at [start,end) is a
// four-component version number rather than an address. A version and an
// IPv4 literal are syntactically identical, so context is the only signal
// available, and without it every `Chrome/120.0.0.0` User-Agent string in a
// codebase reports as a hardcoded public address.
func looksLikeVersionLiteral(content []byte, start, end int) bool {
	from := start - versionLookback
	if from < 0 {
		from = 0
	}
	before := strings.ToLower(string(content[from:start]))
	if versionContextRe.MatchString(before) {
		return true
	}
	// A fifth NUMERIC component means the regex clipped a longer dotted run:
	// `1.3.6.1.4.1.311` is an OID, `537.36.1.2.3` a build string. The digit
	// requirement matters: `169.254.169.254.nip.io` is a hostname wrapping
	// a real address, and must stay reported.
	if end+1 < len(content) && content[end] == '.' && content[end+1] >= '0' && content[end+1] <= '9' {
		return true
	}
	// …and the same run seen from its tail: after `42.134.72.206` was skipped
	// for its fifth component, the regex starts again at `61.3.1.7` (an OID
	// written as DER arcs in fabgpt-faq). A digit and a dot before the match
	// mean it is the end of a longer number, never a host.
	if start >= 2 && content[start-1] == '.' && content[start-2] >= '0' && content[start-2] <= '9' {
		return true
	}
	return false
}

// publicResolvers is the closed set of well-known public DNS resolver
// addresses. Hardcoding one is a deliberate, documented choice (they are
// globally anycast and outlive every project that references them), so it is
// reported as information rather than as "infrastructure coupling".
var publicResolvers = map[string]bool{
	"8.8.8.8": true, "8.8.4.4": true, // Google
	"1.1.1.1": true, "1.0.0.1": true, "1.1.1.2": true, "1.0.0.2": true, // Cloudflare
	"1.1.1.3": true, "1.0.0.3": true, // Cloudflare for Families (malware + adult filter)
	"9.9.9.9": true, "9.9.9.10": true, "9.9.9.11": true, // Quad9
	"149.112.112.112": true, "149.112.112.10": true, "149.112.112.11": true,
	"208.67.222.222": true, "208.67.220.220": true, // OpenDNS
	"208.67.222.220": true, "208.67.220.222": true,
	"94.140.14.14": true, "94.140.15.15": true, // AdGuard
	"94.140.14.15": true, "94.140.15.16": true, // AdGuard family
	"94.140.14.140": true, "94.140.14.141": true, // AdGuard non-filtering
	"76.76.2.0": true, "76.76.10.0": true, // ControlD
	"185.228.168.9": true, "185.228.169.9": true, // CleanBrowsing
	"4.2.2.1": true, "4.2.2.2": true, // Level3
	"77.88.8.8": true, "77.88.8.1": true, // Yandex
	// Chinese public resolvers. Repeated-octet addresses, so without an entry
	// here the synthetic-octet rule would call them placeholders.
	"114.114.114.114": true, "114.114.115.115": true, // 114DNS
	"223.5.5.5": true, "223.6.6.6": true, // AliDNS
	"119.29.29.29": true, // DNSPod
	"180.76.76.76": true, // Baidu
	// Found in the propagation checkers of the author's repositories (linux,
	// fqdn-model), each labelled there as a public resolver.
	"156.154.70.1": true, "156.154.71.1": true, // Neustar / Vercara UltraDNS Public
	"8.26.56.26": true, "8.20.247.20": true, // Comodo Secure DNS
	"195.46.39.39": true, "195.46.39.40": true, // SafeDNS
	"216.146.35.35": true, "216.146.36.36": true, // Oracle Dyn (dns-global-recursive)
	// Deliberately absent: resolvers that no longer answer, so a project still
	// naming one has a real defect and the warning is the right finding. On
	// 2026-12-30 none of these returned an A record over UDP or TCP from two
	// networks: Norton ConnectSafe (199.85.126.0/24, closed in 2018), Verisign
	// (64.6.64.6, 64.6.65.6), UncensoredDNS (91.239.100.100, 89.233.43.71) and
	// Alternate DNS (198.101.242.72, 23.253.163.53).
}

// wellKnownServices are addresses their operator publishes as fixed, which a
// project names on purpose. Not resolvers, so not in publicResolvers.
var wellKnownServices = map[string]bool{
	// The 13 root servers (IANA root hints, named.root). b.root moved to
	// 170.247.170.2 in 2023 and kept answering on the old address.
	"198.41.0.4": true, "170.247.170.2": true, "199.9.14.201": true, "192.33.4.12": true,
	"199.7.91.13": true, "192.203.230.10": true, "192.5.5.241": true, "192.112.36.4": true,
	"198.97.190.53": true, "192.36.148.17": true, "192.58.128.30": true, "193.0.14.129": true,
	"199.7.83.42": true, "202.12.27.33": true,
	// SafeSearch VIPs a filtering resolver answers with: forcesafesearch.google.com
	// and restrict.youtube.com (216.239.38.120), restrictmoderate.youtube.com
	// (216.239.38.119), strict.bing.com (204.79.197.220).
	"216.239.38.120": true, "216.239.38.119": true, "204.79.197.220": true,
	// Azure's WireServer, the same address in every Azure region; SSRF guards
	// list it next to 169.254.169.254.
	"168.63.129.16": true,
}

// isSequentialOctets reports whether the four octets form a strictly
// consecutive run, ascending or descending: 1.2.3.4, 5.6.7.8, 4.3.2.1.
// Real allocations are never laid out that way, so such a literal is a
// documentation stand-in by construction: the same reasoning RFC 5737
// applies to 192.0.2.0/24, just without the RFC.
func isSequentialOctets(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	asc, desc := true, true
	for i := 1; i < 4; i++ {
		if int(v4[i]) != int(v4[i-1])+1 {
			asc = false
		}
		if int(v4[i]) != int(v4[i-1])-1 {
			desc = false
		}
	}
	return asc || desc
}

// isSyntheticOctets reports whether an address is laid out the way a person
// invents one for a test or an example rather than the way an allocation looks:
//
//   - every octet equal: 2.2.2.2, 7.7.7.7;
//   - the last three equal: 100.1.1.1;
//   - the last three in a run with a step of 1, either way, none of them
//     zero: 100.1.2.3, 100.4.5.6, 100.7.8.9.
//
// A step of 10 (100.10.20.30) was part of this rule and was removed after
// review: it also describes real allocations (52.20.30.40 is an AWS address),
// and three findings were not worth hiding those.
//
// It is weaker than isSequentialOctets, which demands all FOUR octets in a run,
// so it only ever moves a finding from warning to info: the finding stays
// visible, with advice to double-check. Found in Rust test modules that wire
// `"fra:100.1.2.3,syd:100.4.5.6:9999,100.7.8.9"` (traefik-simple-cdn, zion):
// about one warning in ten of a sweep over the author's own repositories.
func isSyntheticOctets(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	a, b, c, d := int(v4[0]), int(v4[1]), int(v4[2]), int(v4[3])
	if a != 0 && a != 255 && a == b && b == c && c == d {
		return true
	}
	if b == 0 || b == 255 || c == 0 || d == 0 {
		return false
	}
	if b == c && c == d {
		return true
	}
	step := c - b
	if d-c == step && (step == 1 || step == -1) {
		return true
	}
	return false
}

// sectionRefRe matches the word or sign that introduces a numbered section of a
// document, immediately before a dotted number: `RFC 6749 §4.1.2.1`,
// `Req 4.2.1.1:`, `section 4.2.1.1`, `clause 3.1.2.1`. Checked against the
// lower-cased text before a match.
var sectionRefRe = regexp.MustCompile(`(?:§|\bsections?|\bsec\.|\bclauses?|\brequirements?|\breq\.?|\bannex|\bappendix|\barticles?|\bchapters?|\bsubsections?|\bparagraphs?|\bpara\.)\s*[#:.]?\s*$` +
	// `RFC 5280, 4.1.2.5` and `RFC 9309 2.3.1.4`: the RFC number is the keyword.
	`|\brfc\s*\d{1,5}\s*,?\s*$` +
	// the second end of a range, `§§6.2.1–6.2.1.1`
	`|(?:§|\bsections?)\s*\d+(?:\.\d+)+\s*[-\x{2013}\x{2014}]\s*$`)

// sectionNumberMaxOctet bounds how large a section number's components are. A
// standard's numbering is small (PCI DSS 12.10.7.3, CIS 5.2.17.9, RFC 6749
// 4.1.2.1); a real address has all four octets that low about once in five
// thousand, which is the price of reading the keyword as evidence.
const sectionNumberMaxOctet = 30

// looksLikeSectionNumber reports whether the dotted quad at [start,end) is a
// section number quoted from a standard, `RFC 6749 §4.1.2.1`, rather than an
// address. Like a version literal it is byte-identical to a dotted quad and
// only its surroundings tell them apart, so BOTH conditions are required: the
// keyword directly before it, and small components. Either alone would hide
// `req 45.33.32.156 GET /` or `section 51.222.140.163`.
func looksLikeSectionNumber(content []byte, start, end int) bool {
	from := start - versionLookback
	if from < 0 {
		from = 0
	}
	if !sectionRefRe.MatchString(strings.ToLower(string(content[from:start]))) {
		return false
	}
	ip := net.ParseIP(string(content[start:end]))
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	for _, o := range v4 {
		if int(o) > sectionNumberMaxOctet {
			return false
		}
	}
	return true
}

// proseExtensions are the documentation formats where an address or an ASN is
// being described to a reader rather than configured for a machine.
var proseExtensions = map[string]bool{
	".md": true, ".markdown": true, ".mdx": true,
	".rst": true, ".adoc": true, ".asciidoc": true,
	".txt": true, ".tex": true, ".org": true,
}

// isProseFile reports whether rel is a documentation file.
func isProseFile(rel string) bool {
	return proseExtensions[strings.ToLower(filepath.Ext(rel))]
}

// licenseBasenames are the verbatim-boilerplate files every project carries.
// Their http:// URLs and addresses are the licence text itself.
func isLicenseBasename(name string) bool {
	lower := strings.ToLower(name)
	lower = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(lower, ".md"), ".txt"), ".rst")
	switch lower {
	case "license", "licence", "licenses", "licences", "copying", "copyright",
		"notice", "unlicense", "license-mit", "license-apache":
		return true
	}
	return strings.HasPrefix(lower, "license-") || strings.HasPrefix(lower, "licence-")
}

// packedPathRe matches a number glued to a negative fraction, `7-.21`: the
// shorthand of minified SVG path data, found in no address, version or date.
var packedPathRe = regexp.MustCompile(`\d-\.\d`)

// quotedAlone reports whether the match at [start,end) is the whole content of
// a quoted string, `"10.0.0.1"`: an address someone wrote down, even on a line
// that otherwise carries geometry.
func quotedAlone(content []byte, start, end int) bool {
	if start < 1 || end >= len(content) {
		return false
	}
	q := content[start-1]
	return (q == '"' || q == '\'' || q == '`') && content[end] == q
}

// reverseZoneAfter returns "in-addr" or "ip6" when the match ending at end is
// followed by `.in-addr.arpa` or `.ip6.arpa` (any case), "" otherwise.
func reverseZoneAfter(content []byte, end int) string {
	rest := strings.ToLower(string(content[end:min(len(content), end+14)]))
	switch {
	case strings.HasPrefix(rest, ".in-addr.arpa"):
		return "in-addr"
	case strings.HasPrefix(rest, ".ip6.arpa"):
		return "ip6"
	}
	return ""
}

// reverseIPv4 returns d.c.b.a for a.b.c.d.
func reverseIPv4(ip net.IP) net.IP {
	v4 := ip.To4()
	return net.IPv4(v4[3], v4[2], v4[1], v4[0])
}

// isWellKnownOID reports whether a dotted quad is an object identifier of an arc
// that certificate code spells out by hand: X.520 attribute types (2.5.4.N:
// 2.5.4.3 commonName, 2.5.4.6 countryName), X.509 certificate extensions
// (2.5.29.N) and the RFC 8410 curve OIDs (1.3.101.110-113: X25519, X448,
// Ed25519, Ed448). Those ranges are allocated address space, but a host there
// written next to `"countryName"` would be a coincidence nobody has met.
func isWellKnownOID(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	switch {
	case v4[0] == 2 && v4[1] == 5 && (v4[2] == 4 || v4[2] == 29):
		return true
	case v4[0] == 1 && v4[1] == 3 && v4[2] == 101 && v4[3] >= 110 && v4[3] <= 113:
		return true
	}
	return false
}
