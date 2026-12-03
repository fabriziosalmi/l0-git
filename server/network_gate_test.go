package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"testing"
)

// Each row plants one address shape and asserts the (severity, FilePath
// suffix) pair the gate is supposed to emit.
func TestNetworkScan_Classification(t *testing.T) {
	cases := []struct {
		name         string
		content      string
		wantSeverity string
		wantSuffix   string // suffix of FilePath (after the line number)
	}{
		{"public_ipv4", "host = 93.184.216.34\n", SeverityWarning, "ipv4_public"},
		{"private_192", "addr = 192.168.1.10\n", SeverityInfo, "ipv4_private"},
		{"private_10", "addr = 10.0.0.5\n", SeverityInfo, "ipv4_private"},
		{"public_cidr", "deny 93.184.216.0/24\n", SeverityWarning, "cidr_public"},
		{"private_cidr", "allow 10.0.0.0/8\n", SeverityInfo, "cidr_private"},
		{"asn", "AS15169 routes everything\n", SeverityInfo, "asn"},
	}
	// net.txt is prose; ASN detection is code/config-only, so the ASN row
	// needs a config extension.
	fileFor := func(name string) string {
		if name == "asn" {
			return "net.conf"
		}
		return "net.txt"
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := initRepoWithFiles(t, map[string]string{fileFor(tc.name): tc.content})
			fs, err := checkNetworkScan(context.Background(), root, nil)
			if err != nil {
				t.Fatal(err)
			}
			matched := false
			for _, f := range fs {
				if f.Severity == tc.wantSeverity && strings.HasSuffix(f.FilePath, ":"+tc.wantSuffix) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("no finding matched (severity=%s, suffix=%s); got: %+v",
					tc.wantSeverity, tc.wantSuffix, fs)
			}
		})
	}
}

// Doc-range addresses (RFC 5737 / 2544 / 6598, MCAST-TEST-NET) are intended
// for documentation/testing: emitting a finding only adds noise.
func TestNetworkScan_DocRangeSuppressed(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"test_net_1", "addr = 192.0.2.42\n"},
		{"test_net_3", "addr = 203.0.113.7\n"},
		{"cgnat_cidr", "range = 100.64.0.0/10\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := initRepoWithFiles(t, map[string]string{"net.txt": tc.content})
			fs, err := checkNetworkScan(context.Background(), root, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(fs) != 0 {
				t.Fatalf("doc-range must produce no findings; got: %+v", fs)
			}
		})
	}
}

// Changelog / release-notes files reference IPs descriptively, not wired
// addresses: every match is a self-referential FP. Skip by basename.
func TestNetworkScan_SkipsChangelogFiles(t *testing.T) {
	for _, name := range []string{"CHANGELOG.md", "HISTORY.md", "RELEASES.md", "CHANGES.md"} {
		t.Run(name, func(t *testing.T) {
			root := initRepoWithFiles(t, map[string]string{name: "added 8.8.8.8 to docs\n"})
			fs, err := checkNetworkScan(context.Background(), root, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(fs) != 0 {
				t.Fatalf("changelog must be skipped; got: %+v", fs)
			}
		})
	}
}

// Tabular data files (CSV/JSONL/TSV/…) ARE address lists by definition,
// blocklists, ASN dumps, fingerprint datasets. Default behaviour:
// skipped by network_scan so users aren't drowned in payload findings.
func TestNetworkScan_SkipsDataFilesByDefault(t *testing.T) {
	for _, name := range []string{
		"blocklist.csv",
		"fingerprints.jsonl",
		"asn-dump.tsv",
		"events.ndjson",
	} {
		t.Run(name, func(t *testing.T) {
			root := initRepoWithFiles(t, map[string]string{
				name:      "8.8.8.8\n1.1.1.1\n",
				"net.txt": "see 9.9.9.9 in source\n",
			})
			fs, err := checkNetworkScan(context.Background(), root, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				if strings.HasPrefix(f.FilePath, name) {
					t.Errorf("default scan must skip %s: %+v", name, f)
				}
			}
			// The .txt file in the same repo must still produce findings.
			txtHit := false
			for _, f := range fs {
				if strings.HasPrefix(f.FilePath, "net.txt") {
					txtHit = true
				}
			}
			if !txtHit {
				t.Errorf("expected net.txt to still be scanned, got: %+v", fs)
			}
		})
	}
}

// Loopback (127.0.0.0/8, ::1) is opt-in: a local-dev default is never a
// security concern, so it stays silent unless report_loopback is set.
func TestNetworkScan_LoopbackOptIn(t *testing.T) {
	root := initRepoWithFiles(t, map[string]string{"net.txt": "addr = 127.0.0.1\n"})

	fs, err := checkNetworkScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":ipv4_loopback") {
			t.Errorf("loopback must be off by default: %+v", f)
		}
	}

	fs, err = checkNetworkScan(context.Background(), root, []byte(`{"report_loopback":true}`))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":ipv4_loopback") {
			found = true
		}
	}
	if !found {
		t.Errorf("report_loopback must re-enable loopback findings: %+v", fs)
	}
}

// The unspecified address is opt-in for the same reason loopback is: inside
// a container `--host 0.0.0.0` is the only correct bind, so the literal is a
// deployment fact the gate cannot distinguish from a real exposure.
func TestNetworkScan_UnspecifiedOptIn(t *testing.T) {
	root := initRepoWithFiles(t, map[string]string{"net.txt": "bind = 0.0.0.0\n"})

	fs, err := checkNetworkScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":ipv4_unspecified") {
			t.Errorf("unspecified must be off by default: %+v", f)
		}
	}

	fs, err = checkNetworkScan(context.Background(), root, []byte(`{"report_unspecified":true}`))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":ipv4_unspecified") {
			found = true
		}
	}
	if !found {
		t.Errorf("report_unspecified must re-enable the finding: %+v", fs)
	}
}

// A file whose lines are overwhelmingly bare IP/CIDR literals is an address
// list (blocklist, Tor dump, resolver cache): the addresses are the payload.
// These have no structured data-file extension, so they must be caught by
// content, not by isDefaultDataFile.
func TestNetworkScan_SkipsBareAddressListByContent(t *testing.T) {
	var b strings.Builder
	b.WriteString("# tor exit-node blocklist\n")
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&b, "203.%d.%d.%d\n", i%200+1, i, i+1)
	}
	b.WriteString("10.0.0.0/8 ; private range\n")
	root := initRepoWithFiles(t, map[string]string{
		"tor_blacklist.txt": b.String(),
		"main.go":           "addr := \"8.8.8.8\" // resolver\n",
	})
	fs, err := checkNetworkScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasPrefix(f.FilePath, "tor_blacklist.txt") {
			t.Errorf("address-list file must be skipped by content: %+v", f)
		}
	}
	// The real source reference must still be reported.
	srcHit := false
	for _, f := range fs {
		if strings.HasPrefix(f.FilePath, "main.go") {
			srcHit = true
		}
	}
	if !srcHit {
		t.Errorf("expected main.go to still be scanned, got: %+v", fs)
	}
}

// skip_default_data_files=false forces the address list to be scanned.
func TestNetworkScan_BareAddressListScannedWhenFlagOff(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&b, "203.0.%d.%d\n", i, i+1)
	}
	root := initRepoWithFiles(t, map[string]string{"list.txt": b.String()})
	fs, err := checkNetworkScan(context.Background(), root,
		[]byte(`{"skip_default_data_files":false}`))
	if err != nil {
		t.Fatal(err)
	}
	hit := false
	for _, f := range fs {
		if strings.HasPrefix(f.FilePath, "list.txt") {
			hit = true
		}
	}
	if !hit {
		t.Errorf("with skip_default_data_files=false the list must be scanned, got %d findings", len(fs))
	}
}

// The heuristic must not fire on ordinary source: a file with a couple of
// addresses among many non-address lines is NOT an address list.
func TestNetworkScan_SourceWithFewAddressesNotSkipped(t *testing.T) {
	src := "package main\n\nfunc main() {\n\tdial(\"8.8.8.8\")\n\tdial(\"1.1.1.1\")\n\tdoStuff()\n}\n"
	root := initRepoWithFiles(t, map[string]string{"net.go": src})
	fs, err := checkNetworkScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	for _, f := range fs {
		if strings.HasPrefix(f.FilePath, "net.go") {
			hits++
		}
	}
	if hits == 0 {
		t.Errorf("source file with embedded IPs must still be scanned, got: %+v", fs)
	}
}

// A short list under the line floor is still scanned: too few lines to be
// confident it's a payload dump rather than a pinned-host config.
func TestNetworkScan_ShortAddressListStillScanned(t *testing.T) {
	root := initRepoWithFiles(t, map[string]string{
		"hosts.txt": "8.8.8.8\n1.1.1.1\n9.9.9.9\n",
	})
	fs, err := checkNetworkScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	hit := false
	for _, f := range fs {
		if strings.HasPrefix(f.FilePath, "hosts.txt") {
			hit = true
		}
	}
	if !hit {
		t.Errorf("short address list (< floor) must still be scanned, got: %+v", fs)
	}
}

// CIDR matches must shadow the bare IPv4 inside them, otherwise we'd emit
// "10.0.0.0/8 (cidr)" AND "10.0.0.0 (ipv4)" for the same span.
func TestNetworkScan_CIDRDoesNotDoubleFire(t *testing.T) {
	root := initRepoWithFiles(t, map[string]string{"net.txt": "block 10.0.0.0/8 here\n"})
	fs, err := checkNetworkScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(fs), fs)
	}
	if !strings.HasSuffix(fs[0].FilePath, ":cidr_private") {
		t.Errorf("expected cidr finding, got: %+v", fs[0])
	}
}

// Octet > 255 must not pass the parse step: protects against false hits
// like "256.300.0.1".
// Extended documentation ranges (TEST-NET-2, CGNAT, MCAST-TEST-NET) must
// be classified as doc-range (info), not flagged as public (warning).
func TestNetworkScan_ExtendedDocRanges(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"test_net_2_198.18", "addr = 198.18.0.1\n"},
		{"test_net_2_198.19", "addr = 198.19.255.254\n"},
		{"cgnat_100.64", "addr = 100.64.0.1\n"},
		{"cgnat_100.127", "addr = 100.127.255.254\n"},
		{"mcast_test_net", "addr = 233.252.0.42\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := initRepoWithFiles(t, map[string]string{"net.txt": tc.content})
			fs, err := checkNetworkScan(context.Background(), root, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				if f.Severity == SeverityWarning {
					t.Errorf("%s: doc-range IP must not be a warning; got: %+v", tc.name, f)
				}
			}
		})
	}
}

func TestNetworkScan_RejectsInvalidOctets(t *testing.T) {
	root := initRepoWithFiles(t, map[string]string{"net.txt": "bogus 999.999.999.999\n"})
	fs, err := checkNetworkScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("expected no findings for invalid octet, got: %+v", fs)
	}
}

func TestNetworkScan_NotGitRepo(t *testing.T) {
	fs, err := checkNetworkScan(context.Background(), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Severity != SeverityInfo {
		t.Errorf("expected one info skip, got: %+v", fs)
	}
}

// IANA special-purpose ranges that are not globally reachable. 192.0.0.0/24 is
// the one the public-repo sweep reported as a PUBLIC address at warning, from
// an SSRF blocklist.
func TestClassifyIPv4_SpecialPurposeRanges(t *testing.T) {
	reserved := []string{
		"192.0.0.0", "192.0.0.8", "192.0.0.170", "192.0.0.255", // IETF protocol assignments
		"192.88.99.1",          // deprecated 6to4 relay anycast
		"0.1.2.3", "0.255.0.1", // this-network
	}
	for _, a := range reserved {
		sev, cat := classifyIPv4(net.ParseIP(a))
		if sev != SeverityInfo || cat != "reserved" {
			t.Errorf("%s = (%s, %s), want (info, reserved)", a, sev, cat)
		}
	}
	// The ranges' immediate neighbours are ordinary allocated space and must
	// keep reporting as public: a boundary one address too wide would hide a
	// hardcoded production endpoint.
	public := []string{"192.0.1.1", "191.255.255.254", "192.88.98.1", "192.88.100.1", "1.0.0.9"}
	for _, a := range public {
		sev, cat := classifyIPv4(net.ParseIP(a))
		if sev != SeverityWarning || cat != "public" {
			t.Errorf("%s = (%s, %s), want (warning, public)", a, sev, cat)
		}
	}
	// 0.0.0.0 keeps its own category; the /8 must not swallow it.
	if _, cat := classifyIPv4(net.ParseIP("0.0.0.0")); cat != "unspecified" {
		t.Errorf("0.0.0.0 = %s, want unspecified", cat)
	}
}

func TestClassifyIPv4_FilteringResolvers(t *testing.T) {
	for _, a := range []string{"1.1.1.3", "1.0.0.3", "94.140.14.15", "94.140.15.16", "94.140.14.140", "94.140.14.141"} {
		if _, cat := classifyIPv4(net.ParseIP(a)); cat != "public-resolver" {
			t.Errorf("%s = %s, want public-resolver", a, cat)
		}
	}
	// A neighbour of a resolver is not a resolver.
	for _, a := range []string{"1.1.1.4", "1.0.0.4", "94.140.14.16"} {
		if _, cat := classifyIPv4(net.ParseIP(a)); cat != "public" {
			t.Errorf("%s = %s, want public", a, cat)
		}
	}
}

// networkFindingsAt returns "file:line:rule" for every finding, sorted, so a
// test can assert the exact set.
func networkFindingsAt(t *testing.T, files map[string]string, opts string) []string {
	t.Helper()
	root := initRepoWithFiles(t, files)
	var raw json.RawMessage
	if opts != "" {
		raw = json.RawMessage(opts)
	}
	fs, err := checkNetworkScan(context.Background(), root, raw)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.FilePath)
	}
	sort.Strings(out)
	return out
}

// A Rust unit-test module is test code: the address inside it is a fixture.
// The same address after the module's closing brace is production code and
// must be reported. Braces inside strings, char literals and comments must not
// end the module early.
func TestNetworkScan_RustCfgTestModuleSkipped(t *testing.T) {
	src := strings.Join([]string{
		`pub fn listen() -> &'static str { "0" }`, // 1
		`#[cfg(test)]`,                             // 2
		`mod tests {`,                              // 3
		`    const PEER: &str = "10.0.0.7";`,       // 4
		`    fn f() { let s = "}"; let c = '}'; }`, // 5
		`    // a stray } in a comment`,            // 6
		`    /* and { in /* a nested */ block */`,  // 7
		`    const RAW: &str = r#"}"#;`,            // 8
		`    const NET: &str = "192.168.50.0/24";`, // 9
		`}`, // 10
		`pub const DEFAULT_PEER: &str = "10.0.0.7";`, // 11
		``,
	}, "\n")
	got := networkFindingsAt(t, map[string]string{"src/net.rs": src}, "")
	want := []string{"src/net.rs:11:ipv4_private"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("want %v, got %v", want, got)
	}
	// skip_default_fixture_paths=false scans test code too, files and modules.
	got = networkFindingsAt(t, map[string]string{"src/net.rs": src}, `{"skip_default_fixture_paths": false}`)
	want = []string{"src/net.rs:11:ipv4_private", "src/net.rs:4:ipv4_private", "src/net.rs:9:cidr_private"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("with skip_default_fixture_paths=false: want %v, got %v", want, got)
	}
}

// The attribute covers ONE item. A brace-less item ends at its `;`, so the
// next line is production code; and a module whose closing brace is never
// found is not skipped at all.
func TestNetworkScan_RustCfgTestScopeIsTheItemOnly(t *testing.T) {
	src := "#[cfg(test)]\nuse super::*;\nconst PEER: &str = \"10.0.0.8\";\n"
	if got := networkFindingsAt(t, map[string]string{"src/a.rs": src}, ""); len(got) != 1 || got[0] != "src/a.rs:3:ipv4_private" {
		t.Errorf("an address after a cfg(test) use statement is production code; got %v", got)
	}
	src = "#[cfg(test)]\nmod tests {\n    const PEER: &str = \"10.0.0.9\";\n"
	if got := networkFindingsAt(t, map[string]string{"src/b.rs": src}, ""); len(got) != 1 || got[0] != "src/b.rs:3:ipv4_private" {
		t.Errorf("an unclosed module must not hide its addresses; got %v", got)
	}
	// #[cfg(any(test, …))] also compiles into the product.
	src = "#[cfg(any(test, feature = \"dev\"))]\nmod dev {\n    const PEER: &str = \"10.0.0.10\";\n}\n"
	if got := networkFindingsAt(t, map[string]string{"src/c.rs": src}, ""); len(got) != 1 {
		t.Errorf("cfg(any(test, …)) is not test-only code; got %v", got)
	}
	// #![cfg(test)] at the top of a module file makes the whole file test code.
	src = "#![cfg(test)]\nuse super::*;\nconst PEER: &str = \"10.0.0.11\";\n"
	if got := networkFindingsAt(t, map[string]string{"src/d.rs": src}, ""); len(got) != 0 {
		t.Errorf("a file under #![cfg(test)] is test code; got %v", got)
	}
}

func TestRustTestLines_Lexer(t *testing.T) {
	src := strings.Join([]string{
		`fn a() { let c = '{'; let l: &'static str = "{"; }`, // 1
		`#[cfg(test)]`,               // 2
		`mod t {`,                    // 3
		`    let s = "a \" { b";`,    // 4
		`    let e = '\'';`,          // 5
		`    let u = '\u{7b}';`,      // 6
		`    let r = br##"}"# }"##;`, // 7
		`    let m = '中';`,           // 8
		`}`,                          // 9
		`fn b() {}`,                  // 10
	}, "\n")
	mask := rustTestLines([]byte(src))
	for l := 1; l <= 10; l++ {
		want := l >= 2 && l <= 9
		if mask[l] != want {
			t.Errorf("line %d: in test = %v, want %v", l, mask[l], want)
		}
	}
}

// doc-placeholder ranges are dropped unless report_doc_placeholders is set,
// for both the host and the network form.
func TestNetworkScan_DocPlaceholdersOptIn(t *testing.T) {
	files := map[string]string{"conf.yaml": "peer: 1.2.3.4\nallow: 1.2.3.0/24\n"}
	if got := networkFindingsAt(t, files, ""); len(got) != 0 {
		t.Errorf("doc-placeholders must be dropped by default; got %v", got)
	}
	got := networkFindingsAt(t, files, `{"report_doc_placeholders": true}`)
	want := []string{"conf.yaml:1:ipv4_doc-placeholder", "conf.yaml:2:cidr_doc-placeholder"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("with the opt-in: want %v, got %v", want, got)
	}
}

// A private address in ONE documentation file is an example. The same literal
// in a second doc file, or in a non-test source file (a default someone will
// deploy), is reported everywhere it appears.
func TestNetworkScan_PrivateAddressInDocsNeedsASecondFile(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"one doc file", map[string]string{
			"README.md": "Point it at 10.0.0.10.\nSee 169.254.0.0/16.\n",
		}, nil},
		{"two doc files", map[string]string{
			"README.md":       "Point it at 10.0.0.10.\n",
			"docs/install.md": "Use 10.0.0.10 here too.\n",
		}, []string{"README.md:1:ipv4_private", "docs/install.md:1:ipv4_private"}},
		{"doc plus non-test source", map[string]string{
			"README.md":   "Point it at 10.0.0.10.\n",
			"src/main.rs": "const DEFAULT_HOST: &str = \"10.0.0.10\";\n",
		}, []string{"README.md:1:ipv4_private", "src/main.rs:1:ipv4_private"}},
		{"doc plus test code only", map[string]string{
			"README.md":   "Point it at 10.0.0.10.\n",
			"src/main.rs": "#[cfg(test)]\nmod tests {\n    const H: &str = \"10.0.0.10\";\n}\n",
			"tests/it.rs": "const H: &str = \"10.0.0.10\";\n",
		}, nil},
		{"a docs/ file that is not markdown", map[string]string{
			"docs/example.yaml": "host: 192.168.7.7\n",
		}, nil},
		{"a source file alone is still reported", map[string]string{
			"config.yaml": "host: 192.168.7.7\n",
		}, []string{"config.yaml:1:ipv4_private"}},
		{"a public address in one doc is still reported", map[string]string{
			"README.md": "Upstream is 93.184.216.34.\n",
		}, []string{"README.md:1:ipv4_public"}},
		{"same literal, not a containing range", map[string]string{
			"README.md":   "Point it at 10.0.0.10.\n",
			"config.yaml": "allow: 10.0.0.0/8\n",
		}, []string{"config.yaml:1:cidr_private"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := networkFindingsAt(t, tc.files, "")
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("want %v, got %v", tc.want, got)
			}
		})
	}
}
