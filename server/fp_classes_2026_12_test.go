package main

import (
	"context"
	"strings"
	"testing"
)

// False positives of network_scan found on 2026-12-29 by listing the open
// warnings of 123 public repositories (the LXC scan behind the grafana Code
// health dashboard): 122 network_scan findings, most of them not an address.
// Each test quotes the line that exposed the class and pairs the suppression
// with what it must NOT silence.

// networkDefault scans one line with the gate's defaults (loopback and
// unspecified off), which is what a user sees.
func networkDefault(t *testing.T, rel, line string) []string {
	t.Helper()
	var out []string
	for _, f := range scanNetworkLine(rel, 1, []byte(line), false, false, isProseFile(rel)) {
		out = append(out, f.Severity+"/"+f.FilePath[strings.LastIndex(f.FilePath, ":")+1:])
	}
	return out
}

func assertQuiet(t *testing.T, rel string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if got := networkDefault(t, rel, line); len(got) != 0 {
			t.Errorf("must not be reported: %q -> %v", line, got)
		}
	}
}

func assertWarns(t *testing.T, rel string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		got := networkDefault(t, rel, line)
		found := false
		for _, g := range got {
			if strings.HasPrefix(g, SeverityWarning+"/") {
				found = true
			}
		}
		if !found {
			t.Errorf("a real public address must still warn: %q -> %v", line, got)
		}
	}
}

// fabgpt-faq tools_src/10-pki.js keys a table by the DER arcs of an OID:
// `'42.134.72.206.61.3.1.7'`. The forward rule skipped `42.134.72.206` for its
// fifth component, then the regex started again at `61.3.1.7`.
func TestNetworkScan_TailOfALongerDottedRunIsNotAnAddress(t *testing.T) {
	assertQuiet(t, "pki.js",
		`    '42.134.72.206.61.3.1.7': 'P-256',            // 1.2.840.10045.3.1.7 prime256v1`,
		`oid = "1.3.6.1.4.1.311.21.7"`,
	)
	// A hostname in front of the address is not a number in front of it.
	assertWarns(t, "conf.py", `upstream = "edge.51.222.140.163"`)
}

// A reverse-DNS name spells its address backwards: `33.2.0.192.in-addr.arpa`
// is 192.0.2.33, a documentation address; certmate's docs write
// `5.0.20.10.in-addr.arpa` for 10.20.0.5, a private one. An ip6.arpa name is
// nibbles. In each case the gate classifies what the name points at.
func TestNetworkScan_ReverseNamesAreClassifiedByTheAddressTheyName(t *testing.T) {
	assertQuiet(t, "fixture.rs",
		`DnsName::from_str("33.2.0.192.in-addr.arpa").unwrap()`,
		`{"zone": "2.0.192.in-addr.arpa.", "name": "53.2.0.192.IN-ADDR.ARPA."}`,
		`let upper_case = "A.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.B.9.F.F.4.6.0.0.IP6.ARPA";`,
	)
	got := networkDefault(t, "acme.go", `sni := "5.0.20.10.in-addr.arpa"`)
	if len(got) != 1 || got[0] != SeverityInfo+"/ipv4_private" {
		t.Errorf("10.20.0.5 reversed is a private address: %v", got)
	}
	// The reversed form of a public address is still a public address.
	assertWarns(t, "acme.go", `ptr := "163.140.222.51.in-addr.arpa"`)
}

// certmate's domain_health.py: `RBL_SELFTEST_LISTED = '2.0.0.127'`, and its
// release notes `2.0.0.127.zen.spamhaus.org`. RFC 5782 section 5: a DNSBL
// always lists 127.0.0.2 and never 127.0.0.1, queried reversed.
func TestNetworkScan_DNSBLTestEntriesAreReversedLoopback(t *testing.T) {
	assertQuiet(t, "domain_health.py",
		`RBL_SELFTEST_LISTED = '2.0.0.127'      # 127.0.0.2, reversed. Always listed.`,
		`RBL_SELFTEST_UNLISTED = '1.0.0.127'    # 127.0.0.1, reversed. Never listed.`,
		"`2.0.0.127.zen.spamhaus.org`, an address Spamhaus keeps permanently listed",
	)
	got := scanNetworkLine("x.py", 1, []byte(`q = '2.0.0.127'`), true, false, false)
	if len(got) != 1 || !strings.HasSuffix(got[0].FilePath, "ipv4_loopback") {
		t.Errorf("with report_loopback it is reported as loopback: %v", got)
	}
	// Only the N.0.0.127 shape: other addresses ending in .127 are hosts.
	assertWarns(t, "x.py", `host = "51.22.140.127"`)
}

// audiolibri's generate_pages.py writes an SVG path inside a Python string, so
// the d="..." blanking never sees it: `.67-.21 2.2.82.64-.18`.
func TestNetworkScan_PackedPathDataOutsideAnAttribute(t *testing.T) {
	assertQuiet(t, "generate_pages.py",
		`               '0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 '`,
		`               '1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 '`,
	)
	// One glued fraction is not the signature, and a quoted address on a
	// geometry line is still an address.
	assertWarns(t, "x.py",
		`span = "2026-.5"; host = 51.222.140.163`,
		`path = '0 0 .67-.21 1.2-.3 4.5'; upstream = "51.222.140.163"`,
	)
}

// certmate-tools src/lib/util.ts and nis2-public chain.py map X.500 attribute
// OIDs to names; fabgpt-faq comments the RFC 8410 curve OIDs.
func TestNetworkScan_CertificateOIDsAreNotAddresses(t *testing.T) {
	assertQuiet(t, "util.ts",
		`  "2.5.4.6": "C",`,
		`    "2.5.4.11": "organizationalUnitName",`,
		`EXT_SAN = "2.5.29.17"`,
		`    '43.101.112': 'Ed25519',                      // 1.3.101.112`,
	)
	// Next to the arcs: 2.5.5.x and 1.3.101.114 are not those OIDs.
	assertWarns(t, "conf.py", `peer = "2.5.5.10"`, `peer = "1.3.101.114"`)
}

// certmate cites `RFC 5280, 4.1.2.5`; scanprivacy `RFC 9309, 2.3.1.4`;
// secure-dns-manager's SPECS.md a range `§§6.2.1–6.2.1.1`.
func TestNetworkScan_RFCSectionsAndRanges(t *testing.T) {
	assertQuiet(t, "x.py",
		`    """The validity period, notBefore through notAfter inclusive (RFC 5280, 4.1.2.5).`,
		`    public key, the RFC 5280 4.2.1.2 method CertMate's own roots use, so for`,
		`            # RFC 9309, 2.3.1.4: a server error leaves the site's wishes unknown`,
		`pipelined queries ([§§6.2.1–6.2.1.1](https://www.rfc-editor.org/rfc/rfc7766))`,
	)
	// The RFC keyword with large octets, and a dash that is no range.
	assertWarns(t, "x.py",
		`# RFC 1918 says 51.222.140.163 is public`,
		`ranges: 10.0.0.0 - 51.222.140.163`,
	)
}

// log0's bench pins `clickhouse/clickhouse-server:26.12.6.9`.
func TestNetworkScan_ImageTagIsAVersion(t *testing.T) {
	assertQuiet(t, "run_baselines.py",
		`        "clickhouse/clickhouse-server:26.12.6.9",`,
		`image: ghcr.io/acme/api:21.4.3.2`,
	)
	assertWarns(t, "x.py",
		`url = "http://user@host:51.222.140.163"`,
		`listen = "api:51.222.140.163"`,
	)
}

// linux dns/check_propagation.sh and fqdn-model config.ini list public
// resolvers the table did not know; secure-dns-manager uses a.root, scanprivacy
// Azure's WireServer, secure-proxy-manager Google's SafeSearch VIP.
func TestNetworkScan_MoreResolversAndPublishedServiceAddresses(t *testing.T) {
	for line, cat := range map[string]string{
		`    "156.154.70.1"`:                        "ipv4_public-resolver",
		`    "216.146.35.35"`:                       "ipv4_public-resolver",
		`8.26.56.26,8.20.247.20`:                    "ipv4_public-resolver",
		`let root_hint = address("198.41.0.4:53");`: "ipv4_well-known-service",
		`_CLOUD_INTERNAL = frozenset({ipaddress.ip_address("168.63.129.16")})`: "ipv4_well-known-service",
		`$(enforce_target restrict.youtube.com 216.239.38.120 "YouTube")`:      "ipv4_well-known-service",
	} {
		got := networkDefault(t, "x.sh", line)
		for _, g := range got {
			if g != SeverityInfo+"/"+cat {
				t.Errorf("%q -> %v, want info/%s", line, got, cat)
			}
		}
		if len(got) == 0 {
			t.Errorf("%q must still be listed as info/%s", line, cat)
		}
	}
	// Resolvers that no longer answer stay warnings: naming one is a defect.
	assertWarns(t, "x.sh", `    "199.85.126.20"`, `    "64.6.64.6"`, `    "91.239.100.100"`, `    "198.101.242.72"`)
}

// zion's src/vary_tests.rs and secure-dns-manager's recursive_tests.rs are the
// `#[cfg(test)] mod tests;` siblings of their source files; fabgpt-faq's
// tools_test.mjs is a node:test file; secure-proxy-manager's
// ui/tests-layout/fixtures.ts and secure-dns-manager's demo-fixture.json are
// fixtures. All of them are test material under skip_default_fixture_paths.
func TestFixturePaths_SiblingTestFilesAndFixtureBasenames(t *testing.T) {
	for _, rel := range []string{
		"src/vary_tests.rs", "src/resolver/recursive_tests.rs", "src/tests.rs",
		"tools_test.mjs", "lib/api_test.ts", "x_test.js", "x_test.cjs",
		"ui/tests-layout/fixtures.ts", "ui/src/lib/demo-fixture.json", "api_fixtures.py", "fixture.yaml",
	} {
		if !isDefaultFixturePath(rel) {
			t.Errorf("%s is test material", rel)
		}
	}
	for _, rel := range []string{
		"src/contests.rs", "src/latest.ts", "prefixture.go", "fixturesmith.md", "src/attests.rs",
	} {
		if isDefaultFixturePath(rel) {
			t.Errorf("%s is not test material", rel)
		}
	}
}

// End to end: a test sibling's addresses leave no finding, the same address in
// the source file next to it still does.
func TestNetworkScan_RustTestSiblingSkippedEndToEnd(t *testing.T) {
	root := initRepoWithFiles(t, map[string]string{
		"src/vary_tests.rs": "assert_eq!(status(st, \"193.205.1.1\").await, 403);\n",
		"src/vary.rs":       "const UPSTREAM: &str = \"193.205.1.1\";\n",
	})
	fs, err := checkNetworkScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || !strings.HasPrefix(fs[0].FilePath, "src/vary.rs:") {
		t.Errorf("want one finding in src/vary.rs, got %+v", fs)
	}
}
