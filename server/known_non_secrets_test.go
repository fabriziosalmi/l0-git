package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

// ── Tier 1: placeholder syntax ────────────────────────────────────────────────

func TestKnownNonSecret_PlaceholderTemplates(t *testing.T) {
	cases := []string{
		"{{my_secret}}",
		"{{ secret_key }}",
		"${MY_SECRET}",
		"${env:SECRET}",
		"$(MY_SECRET)",
		"<MY_TOKEN>",
		"<REPLACE ME>",
		"%MY_SECRET%",
		"[MY_TOKEN_HERE]",
		"__MY_SECRET__",
		"@MY_SECRET@",
		"#{my_secret}",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("template syntax %q should be non-secret", v)
		}
	}
}

func TestKnownNonSecret_PlaceholderInstructionWords(t *testing.T) {
	cases := []string{
		"changeme",
		"change_me",
		"change-me",
		"CHANGEME",
		"replaceme",
		"replace_me",
		"fill_me_in",
		"todo",
		"not_a_secret",
		"not-a-real-token",
		"dummy",
		"fake",
		"mock",
		"placeholder",
		"redacted",
		"censored",
		"sanitized",
		"masked",
		"test_only",
		"not_set",
		"notset",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("placeholder word %q should be non-secret", v)
		}
	}
}

func TestKnownNonSecret_PlaceholderRepetitiveChars(t *testing.T) {
	cases := []string{
		"xxxxxxxxxxxxxxxx",
		"XXXXXXXXXXXXXXXX",
		"aaaaaaaaaaaaaaaa",
		"00000000000000000000",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("repetitive-char value %q should be non-secret", v)
		}
	}
}

// ── Tier 2: known service defaults ───────────────────────────────────────────

func TestKnownNonSecret_GenericDefaults(t *testing.T) {
	cases := []string{
		"password", "PASSWORD", "Password",
		"secret", "SECRET",
		"admin", "ADMIN",
		"root", "ROOT",
		"12345678",
		"qwerty",
		"changeme",
		"guest", // RabbitMQ
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("generic default %q should be non-secret", v)
		}
	}
}

func TestKnownNonSecret_DatabaseDefaults(t *testing.T) {
	cases := []string{
		"postgres", "postgresql", "pgpassword",
		"mysql", "mariadb", "mysqlpassword",
		"mongo", "mongodb", "mongopassword",
		"redis", "redispassword",
		"cassandra",
		"neo4j",
		"influxdb",
		"couchdb",
		"elastic", "elasticsearch",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("database default %q should be non-secret", v)
		}
	}
}

func TestKnownNonSecret_ServiceDefaults(t *testing.T) {
	cases := []string{
		"minioadmin",                           // MinIO official default
		"grafana",                              // Grafana default password
		"keycloak",                             // Keycloak default
		"sonarqube",                            // SonarQube default
		"harbor12345",                          // Harbor shipped default
		"5iveL!fe",                             // Old GitLab shipped default
		"dev-root-token",                       // Vault dev-server
		"00000000-0000-0000-0000-000000000000", // null UUID
		"localstack",                           // LocalStack default
		"airflow",                              // Airflow default
		"rabbitmq",                             // RabbitMQ
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("service default %q should be non-secret", v)
		}
	}
}

func TestKnownNonSecret_JWTTutorialSecrets(t *testing.T) {
	cases := []string{
		"your-256-bit-secret",
		"your-384-bit-secret",
		"your-512-bit-secret",
		"jwtsecret",
		"jwt_secret",
		"this_is_my_secret_key",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("JWT tutorial secret %q should be non-secret", v)
		}
	}
}

// ── Tier 3: test/sandbox key prefixes ────────────────────────────────────────

func TestKnownNonSecret_StripeTestKeys(t *testing.T) {
	// Use structurally valid prefixes but intentionally short/broken suffixes
	// so GitHub push protection does not flag this source file.
	cases := []string{
		"sk_test_EXAMPLE",
		"pk_test_EXAMPLE",
		"rk_test_EXAMPLE",
		"whsec_test_EXAMPLE",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("Stripe test key prefix %q should be non-secret", v)
		}
	}
}

func TestKnownNonSecret_SquareSandboxKeys(t *testing.T) {
	cases := []string{
		"sandbox-sq0isp-abcdefghijklmnopqrstuvwx",
		"sandbox-sq0atb-abcdefghijklmnopqrstuvwx",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("Square sandbox key %q should be non-secret", v)
		}
	}
}

func TestKnownNonSecret_CheckoutTestKeys(t *testing.T) {
	cases := []string{
		"test_sk_abcdefghijklmnopqrstuvwxyz",
		"test_pk_abcdefghijklmnopqrstuvwxyz",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("Checkout.com test key %q should be non-secret", v)
		}
	}
}

// ── Tier 4: canonical documentation examples ─────────────────────────────────

func TestKnownNonSecret_AWSDocExamples(t *testing.T) {
	cases := []string{
		"AKIAIOSFODNN7EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"AKIAI44QH8DHBEXAMPLE",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("AWS doc example %q should be non-secret", v)
		}
	}
}

func TestKnownNonSecret_JWTDocExample(t *testing.T) {
	// The jwt.io debugger pre-fills this token on every page load.
	jwtIO := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	if !isKnownNonSecret(jwtIO) {
		t.Errorf("jwt.io canonical example should be non-secret")
	}
}

func TestKnownNonSecret_AzuriteKey(t *testing.T) {
	key := "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
	if !isKnownNonSecret(key) {
		t.Errorf("Azurite well-known storage key should be non-secret")
	}
}

// Slack tokens (xoxb-, xoxp-, …) are REAL OAuth tokens: there is no
// official Slack test/sandbox prefix. The all-same-char check in Tier 1
// catches format examples like xoxb-000000000000-000000000000-XXXXXXXX
// (all-X final segment). Real tokens must NOT be exempted.
func TestKnownNonSecret_SlackRealTokenMustNotBeExempted(t *testing.T) {
	real := "xoxb-1a2B3c4D5e6F7g8H12" // realistic Slack bot token
	if isKnownNonSecret(real) {
		t.Errorf("real-looking Slack token %q must NOT be classified as non-secret", real)
	}
}

func TestKnownNonSecret_TwilioTestCredentials(t *testing.T) {
	cases := []string{
		"ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"SKaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	for _, v := range cases {
		if !isKnownNonSecret(v) {
			t.Errorf("Twilio test credential %q should be non-secret", v)
		}
	}
}

// ── Boundary: real-looking high-entropy strings must NOT be exempted ──────────

func TestKnownNonSecret_RealLookingValuesMustFire(t *testing.T) {
	cases := []string{
		// High-entropy strings that look like real keys (not in any exemption list)
		"AKIAJ2EXAMPLE3456789",              // AWS key NOT in doc examples
		"ghp_RealLookingTokenABCDEFGHIJ12",  // realistic GitHub PAT
		"AIzaSyRealGoogleKeyNotInExamples1", // Google API key not in doc examples
	}
	for _, v := range cases {
		if isKnownNonSecret(v) {
			t.Errorf("real-looking value %q was incorrectly classified as non-secret", v)
		}
	}
}

// ── Integration: secrets_scan gate rejects doc examples end-to-end ───────────

func TestSecretsScan_AWSDocExampleNotFlagged(t *testing.T) {
	root := initRepoWithFiles(t, map[string]string{
		"README.md": "Example: AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
	})
	fs, err := checkSecretsScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":aws_access_key") {
			t.Errorf("AWS doc example must not be flagged, got: %+v", f)
		}
	}
}

func TestSecretsScan_JWTIOExampleNotFlagged(t *testing.T) {
	jwtIO := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	root := initRepoWithFiles(t, map[string]string{
		"docs/auth.md": "token: " + jwtIO + "\n",
	})
	fs, err := checkSecretsScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":jwt") {
			t.Errorf("jwt.io canonical example must not be flagged, got: %+v", f)
		}
	}
}

func TestSecretsScan_StripeTestKeyNotFlagged(t *testing.T) {
	// Use short form to avoid GitHub push protection on this source file.
	// The isKnownNonSecret check is unit-tested separately in TestKnownNonSecret_StripeTestKeys.
	root := initRepoWithFiles(t, map[string]string{
		"config.yaml": "stripe_key: sk_test_EXAMPLE\n",
	})
	fs, err := checkSecretsScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":stripe_live") {
			t.Errorf("Stripe test key must not be flagged, got: %+v", f)
		}
	}
}

// makeJWT assembles a syntactically valid token around the given claims JSON.
// The signature is arbitrary high-entropy text: nothing here verifies it, and
// the jwt.io recognition deliberately does not depend on it.
// The signature is 32 bytes, as an HS256 one is (43 characters once encoded):
// a shorter one is not a signature and secrets_scan no longer reports it.
func makeJWT(claims string) string {
	enc := base64.RawURLEncoding
	sig := sha256.Sum256([]byte(claims))
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(claims)) + "." +
		enc.EncodeToString(sig[:])
}

// Editing any claim in the jwt.io debugger re-signs the token, so exact-string
// matching could only ever recognise the two pre-filled ones. This variant is
// the shape the public-repo sweep reported at ERROR from a decoder demo page.
func TestKnownNonSecret_JWTIODebuggerVariant(t *testing.T) {
	variants := []string{
		`{"sub":"1234567890","name":"Jane Doe","role":"admin","iat":1516239022,"exp":1900650622}`,
		`{"sub":"1234567890","name":"John Doe","admin":true,"iat":1516239022}`,
		`{"iat":1516239022,"sub":"1234567890"}`,
	}
	for _, c := range variants {
		if !isKnownNonSecret(makeJWT(c)) {
			t.Errorf("jwt.io debugger variant not recognised: %s", c)
		}
	}
}

// Each fingerprint claim alone is plausible in a real token: a sequential test
// user id, a coincidental timestamp. Only both together identify jwt.io, and a
// token carrying just one of them must still be reported.
func TestKnownNonSecret_JWTWithOnlyOneFingerprintStillFires(t *testing.T) {
	real := []string{
		`{"sub":"1234567890","name":"Jane Doe","iat":1717171717}`,
		`{"sub":"u_8f3a9c","iat":1516239022}`,
		`{"sub":"1234567890"}`,
		`{"iat":1516239022}`,
		// Same digits, different JSON types: not what the debugger emits.
		`{"sub":1234567890,"iat":1516239022}`,
		`{"sub":"1234567890","iat":"1516239022"}`,
	}
	for _, c := range real {
		if isKnownNonSecret(makeJWT(c)) {
			t.Errorf("token with a single jwt.io fingerprint was dismissed: %s", c)
		}
	}
}

func TestSecretsScan_JWTIOVariantNotFlaggedButRealTokenIs(t *testing.T) {
	variant := makeJWT(`{"sub":"1234567890","name":"Jane Doe","role":"admin","iat":1516239022}`)
	real := makeJWT(`{"sub":"u_8f3a9c","role":"admin","iat":1717171717}`)
	root := initRepoWithFiles(t, map[string]string{
		"docs/decoder.html": "var EXAMPLE = '" + variant + "';\n",
		"src/client.js":     "const token = '" + real + "';\n",
	})
	fs, err := checkSecretsScan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sawReal bool
	for _, f := range fs {
		if !strings.HasSuffix(f.FilePath, ":jwt") {
			continue
		}
		if strings.HasPrefix(f.FilePath, "docs/decoder.html") {
			t.Errorf("jwt.io variant must not be flagged: %+v", f)
		}
		if strings.HasPrefix(f.FilePath, "src/client.js") {
			sawReal = true
		}
	}
	if !sawReal {
		t.Errorf("a real-shaped token must still be reported; got %+v", fs)
	}
}
