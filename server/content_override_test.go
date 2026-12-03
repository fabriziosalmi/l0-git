package main

import (
	"context"
	"strings"
	"testing"
)

// Inline directives for the content-scanning gates (secrets_scan,
// connection_strings). The motivating case is a Rust test inside
// `#[cfg(test)]` in a production source file: the fixture is a credential URL
// on purpose, the file cannot be excluded without hiding real findings, and
// before this there was no per-line way to say so.

// prodCredsURL is a credential URL that is reported at error today: a literal,
// non-placeholder password against a public-looking host. (`user:pass` would
// not do: `pass` is a placeholder word and is never reported.)
const prodCredsURL = "postgres://deploy:Tr0ub4dor3x@db.prod.acme.io:5432/app"

func TestParseContentDirective(t *testing.T) {
	cases := []struct {
		name       string
		line       string
		wantIDs    []string // nil = no directive
		wantReason string
		standalone bool
	}{
		{"hash", "# l0git: ignore jwt reason: fixture", []string{"jwt"}, "fixture", true},
		{"slashes", "    // l0git: ignore creds_in_url reason: test asserts refusal", []string{"creds_in_url"}, "test asserts refusal", true},
		{"rust doc comment", "/// l0git: ignore creds_in_url reason: doc", []string{"creds_in_url"}, "doc", true},
		{"block comment", "/* l0git: ignore jwt reason: fixture */", []string{"jwt"}, "fixture", true},
		{"html comment", "<!-- l0git: ignore jwt reason: fixture -->", []string{"jwt"}, "fixture", true},
		{"sql/lua dashes", "-- l0git: ignore creds_in_url reason: seed data", []string{"creds_in_url"}, "seed data", true},
		{"two ids", "# l0git: ignore jwt, creds_in_url reason: both", []string{"jwt", "creds_in_url"}, "both", true},
		{"no reason", "// l0git: ignore jwt", []string{"jwt"}, "", true},
		{"trailing comment", `let u = "x"; // l0git: ignore creds_in_url reason: r`, []string{"creds_in_url"}, "r", false},
		{"block comment before code", `/* l0git: ignore jwt reason: r */ let t = "x";`, []string{"jwt"}, "r", false},
		{"no rule id", "// l0git: ignore", nil, "", false},
		{"no rule id with reason", "// l0git: ignore reason: everything", nil, "", false},
		{"no comment opener", "l0git: ignore jwt reason: r", nil, "", false},
		{"inside a string, no opener", `msg := "l0git: ignore jwt"`, nil, "", false},
		{"not an ignore", "// l0git: check jwt", nil, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ov, standalone := parseContentDirective(tc.line)
			if tc.wantIDs == nil {
				if ov != nil {
					t.Fatalf("want no directive, got %+v", ov)
				}
				return
			}
			if ov == nil {
				t.Fatalf("want directive %v, got none", tc.wantIDs)
			}
			if strings.Join(ov.RuleIDs, ",") != strings.Join(tc.wantIDs, ",") {
				t.Errorf("rule ids = %v, want %v", ov.RuleIDs, tc.wantIDs)
			}
			if ov.Reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", ov.Reason, tc.wantReason)
			}
			if standalone != tc.standalone {
				t.Errorf("standalone = %v, want %v", standalone, tc.standalone)
			}
		})
	}
}

func runConnGate(t *testing.T, files map[string]string) []Finding {
	t.Helper()
	root := initRepoWithFiles(t, files)
	fs, err := checkConnectionStrings(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func runSecretsGate(t *testing.T, files map[string]string) []Finding {
	t.Helper()
	root := initRepoWithFiles(t, files)
	fs, err := checkSecretsScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// findingWithSuffix returns the finding whose FilePath ends with suffix.
func findingWithSuffix(fs []Finding, suffix string) *Finding {
	for i := range fs {
		if strings.HasSuffix(fs[i].FilePath, suffix) {
			return &fs[i]
		}
	}
	return nil
}

// The zion case: a credential URL inside a Rust unit test, silenced by a
// directive on the line above, leaves a visible override_accepted record
// carrying the reason, at info.
func TestConnectionStrings_InlineOverrideInRust(t *testing.T) {
	src := "#[cfg(test)]\nmod tests {\n" +
		"    // l0git: ignore creds_in_url reason: fixture for the test that the snapshot hides credentials\n" +
		"    const URL: &str = \"" + prodCredsURL + "\";\n" +
		"}\n"
	fs := runConnGate(t, map[string]string{"src/metrics.rs": src})
	if f := findingWithSuffix(fs, "src/metrics.rs:4:creds_in_url"); f != nil {
		t.Fatalf("directive must silence creds_in_url: %+v", *f)
	}
	ov := findingWithSuffix(fs, "src/metrics.rs:4:override_creds_in_url")
	if ov == nil {
		t.Fatalf("expected override_accepted finding, got %+v", fs)
	}
	if ov.Severity != SeverityInfo {
		t.Errorf("override severity = %q, want info", ov.Severity)
	}
	if !strings.Contains(ov.Message, "snapshot hides credentials") || !strings.Contains(ov.Message, "directive on line 3") {
		t.Errorf("override message must carry the reason and the directive line: %q", ov.Message)
	}
	if !strings.HasPrefix(ov.Title, "Override accepted: connection_strings/creds_in_url") {
		t.Errorf("override title = %q", ov.Title)
	}
	// The silenced span stays claimed: no lower-tier db_uri on the same bytes.
	if f := findingWithSuffix(fs, ":db_uri"); f != nil {
		t.Errorf("silenced creds_in_url must not resurface as db_uri: %+v", *f)
	}
}

// The same directive on the same line as the code.
func TestConnectionStrings_InlineOverrideSameLine(t *testing.T) {
	src := "let u = \"" + prodCredsURL + "\"; // l0git: ignore creds_in_url reason: refused by the parser test\n"
	fs := runConnGate(t, map[string]string{"src/config.rs": src})
	if findingWithSuffix(fs, ":1:creds_in_url") != nil {
		t.Fatalf("same-line directive must silence creds_in_url: %+v", fs)
	}
	if findingWithSuffix(fs, ":1:override_creds_in_url") == nil {
		t.Fatalf("expected override_accepted finding, got %+v", fs)
	}
}

// Every comment syntax works in the file type that uses it.
func TestConnectionStrings_InlineOverrideCommentSyntaxes(t *testing.T) {
	cases := map[string]string{
		"deploy.sh":    "# l0git: ignore creds_in_url reason: r\n",
		"main.py":      "# l0git: ignore creds_in_url reason: r\n",
		"app.ts":       "// l0git: ignore creds_in_url reason: r\n",
		"style.c":      "/* l0git: ignore creds_in_url reason: r */\n",
		"page.vue":     "<!-- l0git: ignore creds_in_url reason: r -->\n",
		"seed.sql":     "-- l0git: ignore creds_in_url reason: r\n",
		"settings.lua": "-- l0git: ignore creds_in_url reason: r\n",
	}
	for name, directive := range cases {
		t.Run(name, func(t *testing.T) {
			fs := runConnGate(t, map[string]string{name: directive + "x = \"" + prodCredsURL + "\"\n"})
			if findingWithSuffix(fs, ":2:creds_in_url") != nil {
				t.Errorf("%s: directive must silence creds_in_url: %+v", name, fs)
			}
			if findingWithSuffix(fs, ":2:override_creds_in_url") == nil {
				t.Errorf("%s: expected override_accepted, got %+v", name, fs)
			}
		})
	}
}

// What must keep firing.
func TestConnectionStrings_InlineOverrideDoesNotOverreach(t *testing.T) {
	line := "x = \"" + prodCredsURL + "\"\n"
	cases := []struct {
		name string
		src  string
	}{
		{"no directive", line},
		{"wrong rule id", "// l0git: ignore http_remote reason: r\n" + line},
		{"other gate's rule id", "// l0git: ignore jwt reason: r\n" + line},
		{"bare ignore", "// l0git: ignore\n" + line},
		{"bare ignore with reason", "// l0git: ignore reason: everything\n" + line},
		{"wildcard", "// l0git: ignore * reason: everything\n" + line},
		{"no comment opener", "l0git: ignore creds_in_url reason: r\n" + line},
		{"two lines above", "// l0git: ignore creds_in_url reason: r\n\n" + line},
		{"trailing directive on the line above", "y = 1 // l0git: ignore creds_in_url reason: r\n" + line},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := runConnGate(t, map[string]string{"conf.rs": tc.src})
			hit := false
			for _, f := range fs {
				if strings.HasSuffix(f.FilePath, ":creds_in_url") {
					hit = true
					if f.Severity != SeverityError {
						t.Errorf("severity = %q, want error", f.Severity)
					}
				}
				if strings.Contains(f.FilePath, ":override_") {
					t.Errorf("no override may be accepted here: %+v", f)
				}
			}
			if !hit {
				t.Fatalf("creds_in_url must still fire: %+v", fs)
			}
		})
	}
}

// A standalone directive covers the next line only, not a block.
func TestConnectionStrings_InlineOverrideCoversOneLine(t *testing.T) {
	src := "// l0git: ignore creds_in_url reason: r\n" +
		"a = \"" + prodCredsURL + "\"\n" +
		"b = \"" + prodCredsURL + "\"\n"
	fs := runConnGate(t, map[string]string{"conf.rs": src})
	if findingWithSuffix(fs, ":2:override_creds_in_url") == nil {
		t.Errorf("line 2 must be overridden: %+v", fs)
	}
	if findingWithSuffix(fs, ":3:creds_in_url") == nil {
		t.Errorf("line 3 must still fire: %+v", fs)
	}
}

// A directive without `reason:` is accepted, as in every other gate, and the
// override_accepted record is raised to warning so it stands out.
func TestConnectionStrings_InlineOverrideWithoutReasonIsWarning(t *testing.T) {
	src := "// l0git: ignore creds_in_url\nx = \"" + prodCredsURL + "\"\n"
	fs := runConnGate(t, map[string]string{"conf.rs": src})
	if findingWithSuffix(fs, ":2:creds_in_url") != nil {
		t.Fatalf("directive without reason must still silence: %+v", fs)
	}
	ov := findingWithSuffix(fs, ":2:override_creds_in_url")
	if ov == nil {
		t.Fatalf("expected override_accepted, got %+v", fs)
	}
	if ov.Severity != SeverityWarning {
		t.Errorf("override without reason severity = %q, want warning", ov.Severity)
	}
}

func jwtWithSignature(n int) string {
	return "eyJ" + highEntropyAlnum(12) + ".eyJ" + highEntropyAlnum(12) + "." + highEntropyAlnum(n)
}

func TestSecretsScan_InlineOverride(t *testing.T) {
	tok := jwtWithSignature(43)
	src := "fn t() {\n    // l0git: ignore jwt reason: signed with the test key only\n    let tok = \"" + tok + "\";\n}\n"
	fs := runSecretsGate(t, map[string]string{"src/auth.rs": src})
	if findingWithSuffix(fs, ":3:jwt") != nil {
		t.Fatalf("directive must silence jwt: %+v", fs)
	}
	ov := findingWithSuffix(fs, "src/auth.rs:3:override_jwt")
	if ov == nil {
		t.Fatalf("expected override_accepted, got %+v", fs)
	}
	if ov.Severity != SeverityInfo || !strings.Contains(ov.Message, "signed with the test key only") {
		t.Errorf("override = %+v", *ov)
	}
	if strings.Contains(ov.Message, tok) {
		t.Errorf("override message must not carry the token")
	}
}

func TestSecretsScan_InlineOverrideDoesNotOverreach(t *testing.T) {
	line := "let tok = \"" + jwtWithSignature(43) + "\";\n"
	cases := []struct {
		name string
		src  string
	}{
		{"wrong rule id", "// l0git: ignore creds_in_url reason: r\n" + line},
		{"bare ignore", "// l0git: ignore\n" + line},
		{"wildcard", "// l0git: ignore * reason: r\n" + line},
		{"two lines above", "// l0git: ignore jwt reason: r\n\n" + line},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := runSecretsGate(t, map[string]string{"src/auth.rs": tc.src})
			if !findingsContainPattern(fs, "jwt") {
				t.Fatalf("jwt must still fire: %+v", fs)
			}
			for _, f := range fs {
				if strings.Contains(f.FilePath, ":override_") {
					t.Errorf("no override may be accepted here: %+v", f)
				}
			}
		})
	}
}

func TestSecretsScan_InlineOverrideWithoutReasonIsWarning(t *testing.T) {
	src := "# l0git: ignore jwt\nTOKEN=" + jwtWithSignature(43) + "\n"
	fs := runSecretsGate(t, map[string]string{"deploy.sh": src})
	ov := findingWithSuffix(fs, ":2:override_jwt")
	if ov == nil || findingsContainPattern(fs, "jwt") {
		t.Fatalf("want only the override record, got %+v", fs)
	}
	if ov.Severity != SeverityWarning {
		t.Errorf("override without reason severity = %q, want warning", ov.Severity)
	}
}

// JWT precision: a JWS signature is base64url without padding, so the shortest
// real one (HS256, 32 bytes) is 43 characters.
func TestSecretsScan_JWTSignatureLength(t *testing.T) {
	cases := []struct {
		name string
		line string
		want bool
	}{
		{"HS256-length signature", jwtWithSignature(43), true},
		{"ES256-length signature", jwtWithSignature(86), true},
		{"RS256-length signature", jwtWithSignature(342), true},
		{"one character short", jwtWithSignature(42), false},
		// benchmarks/waf-corpus/headers-benign.json:143 in zion, reported at
		// error by 0.3.3: an 11-character "signature".
		{"zion WAF corpus fixture", `  "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc-DEF_123",`, false},
		// Unsigned (alg: none): empty signature segment. Not reported before,
		// not reported now: there is no signing key to rotate.
		{"alg none, empty signature", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := runSecretsGate(t, map[string]string{"benchmarks/waf-corpus/headers-benign.json": tc.line + "\n"})
			if got := findingsContainPattern(fs, "jwt"); got != tc.want {
				t.Fatalf("jwt reported = %v, want %v; findings %+v", got, tc.want, fs)
			}
		})
	}
}
