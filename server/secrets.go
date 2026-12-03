package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// secretPattern is one rule for the secrets_scan gate. We deliberately keep
// a small, high-precision set: every false positive turns into a finding the
// user must triage, so loose patterns (generic "high-entropy string") are
// out of scope until we have an ignore-baseline mechanism.
type secretPattern struct {
	id         string
	title      string
	re         *regexp.Regexp
	minEntropy float64 // 0 = no entropy check; else Shannon bits/char floor
}

// secretPatterns is the active rule set. Adding a pattern means appending
// here: the gate auto-picks it up.
//
// minEntropy = 3.5 on all variable-body patterns filters out placeholder /
// mock / documentation strings (e.g. AKIAIOSFODNN7EXAMPLE, ghp_aaa…) while
// leaving real credentials untouched. Private-key headers are structural
// markers, not variable strings: no entropy check needed there.
var secretPatterns = []secretPattern{
	{id: "aws_access_key", title: "AWS access key ID", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`), minEntropy: 3.5},
	{id: "github_pat_classic", title: "GitHub personal access token", re: regexp.MustCompile(`gh[psoru]_[A-Za-z0-9]{36}`), minEntropy: 3.5},
	{id: "github_pat_fg", title: "GitHub fine-grained PAT", re: regexp.MustCompile(`github_pat_[A-Za-z0-9_]{82}`), minEntropy: 3.5},
	{id: "openai_key", title: "OpenAI API key", re: regexp.MustCompile(`sk-[A-Za-z0-9]{48}`), minEntropy: 3.5},
	{id: "anthropic_key", title: "Anthropic API key", re: regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{40,}`), minEntropy: 3.5},
	{id: "google_api_key", title: "Google API key", re: regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`), minEntropy: 3.5},
	// Real Slack tokens are `xox<kind>-<digits>-<digits>[-<digits>]-<hex/alnum secret>`.
	// The previous shape (`xox[abprs]-[0-9A-Za-z-]{10,}`) matched any hyphenated
	// word salad after the prefix, so documentation lines like
	// `SLACK_BOT_TOKEN=xoxb-workspace1-token` and a test's
	// `"xoxb-1234567890-1234567890-"` literal both reported as leaked tokens.
	{id: "slack_token", title: "Slack token", re: regexp.MustCompile(`xox[abprs]-[0-9]{10,13}-[0-9]{10,13}(?:-[0-9]{10,13})?-[A-Za-z0-9]{24,}`), minEntropy: 3.5},
	{id: "stripe_live", title: "Stripe live secret key", re: regexp.MustCompile(`sk_live_[0-9A-Za-z]{24,}`), minEntropy: 3.5},
	// The signature segment must be at least jwtMinSignatureLen characters:
	// see that constant. The header and payload floors are unchanged.
	{id: "jwt", title: "JWT-like token", re: regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{` + strconv.Itoa(jwtMinSignatureLen) + `,}`), minEntropy: 3.5},
	{id: "private_key_header", title: "Private key", re: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
}

// jwtMinSignatureLen is the shortest signature segment a signed JWT can have.
// A JWS signature is base64url without padding, so its length follows from
// the algorithm: HS256 (32 bytes) is 43 characters, ES256 86, RS256 342. HS256
// is the shortest in use, so anything shorter was not produced by a signer.
//
// The floor used to be 10, and test data paid for it: a WAF corpus line
// `Bearer eyJhbGciOi….eyJzdWIiOiIxIn0.abc-DEF_123` (an 11-character
// "signature") was reported at error.
//
// An unsigned token (`alg: none`, empty third segment) does not match either,
// as it did not before: it carries no signing key to rotate, and whatever its
// payload holds is not a credential this gate can name.
const jwtMinSignatureLen = 43

// shannonEntropy returns the Shannon entropy in bits per character of s.
// Returns 0 for strings shorter than 2 characters.
func shannonEntropy(s string) float64 {
	if len(s) < 2 {
		return 0
	}
	freq := make(map[rune]int, 64)
	total := 0
	for _, c := range s {
		freq[c]++
		total++
	}
	var h float64
	for _, count := range freq {
		p := float64(count) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

// Files larger than this are skipped: they're almost always artefacts
// (lockfiles, vendored dumps, generated bundles) where every line scan would
// be wasted I/O and any match would be noise.
const secretsMaxFileSize = 2 * 1024 * 1024

// secretMatchSuppressed reports whether a regex match for pattern p should be
// treated as a non-secret and dropped. This is the single FP-suppression chain
// shared by the working-tree gate (checkSecretsScan) and the history gate
// (scanHistoryBlob) so both apply identical filtering: a doc example or
// placeholder must not surface in history just because it was once committed.
//
//   - match:     the bytes the pattern matched
//   - rel:       path of the file/blob (for source-literal detection)
//   - content:   the full line/segment the match sits in
//   - at:        byte offset of the match start within content
//   - following: everything after this line, used to check whether a PEM
//     header is actually followed by key material
func secretMatchSuppressed(p secretPattern, match []byte, rel string, content []byte, at int, following []byte) bool {
	// Entropy floor: skip low-entropy matches (mock data, doc examples,
	// placeholder strings that happen to satisfy the pattern syntax).
	if p.minEntropy > 0 && shannonEntropy(string(match)) < p.minEntropy {
		return true
	}
	// Known-non-secret filter: skip values that are publicly documented
	// defaults, template placeholders, test key prefixes, or canonical
	// documentation examples: they carry zero information advantage.
	if isKnownNonSecret(string(match)) {
		return true
	}
	// Synthetic filler that the entropy floor cannot catch: a token body
	// spelled out as a monotone character run (`abcdefghijklmnopqrstuvwxyz`,
	// `0123456789`) scores maximal entropy precisely because every character
	// is distinct.
	if p.minEntropy > 0 && hasSequentialRun(string(match)) {
		return true
	}
	// private_key_header matches a structural marker, not a value, so the
	// question is never "does this look random" but "is there a key here".
	// The checks are ordered so that evidence of key material always wins:
	//
	//  1. Key material follows       -> report, whatever the surroundings.
	//     An embedded literal is still a leak:
	//     `const k = "-----BEGIN PRIVATE KEY-----\nMIIEow…"`.
	//  2. The file NAME declares a key -> report on the header alone.
	//     `.pem` / `.key` / `id_ed25519` need no corroboration.
	//  3. Otherwise                   -> a mention of the format: an error
	//     message, a README explaining what to paste, a changelog entry
	//     describing this very rule.
	//
	// Ordering matters. An earlier revision consulted the quoted-literal
	// heuristic first, which meant a real key assigned to a source constant
	// was silently dropped: the exact leak this pattern exists to catch.
	if p.id == "private_key_header" {
		if pemBodyFollows(content, at+len(match), following) {
			return false
		}
		return !isKeyFileName(rel)
	}
	return false
}

// keyFileExtensions / keyFileBasenames name a file whose whole reason to
// exist is to hold a private key. In one of those the header is proof enough
// : the body check is skipped so an unusually-wrapped or truncated key still
// fires.
var keyFileExtensions = map[string]bool{
	".pem": true, ".key": true, ".p8": true, ".pkcs8": true, ".pk8": true,
	".priv": true, ".ppk": true, ".jks": true, ".p12": true, ".pfx": true,
}

var keyFileBasenames = map[string]bool{
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	"server.key": true, "client.key": true, "privkey.pem": true,
}

// isKeyFileName reports whether rel names a private-key file.
func isKeyFileName(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	if keyFileBasenames[base] {
		return true
	}
	return keyFileExtensions[strings.ToLower(filepath.Ext(base))]
}

// pemBodyRunRe finds a candidate run of PEM key material. Length alone is not
// enough to conclude anything: see looksLikePEMBody.
var pemBodyRunRe = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

// looksLikePEMBody reports whether line contains a run that is really base64
// of random bytes rather than a long identifier that happens to be
// alphanumeric.
//
// The length test on its own was wrong: a docs sentence containing
// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (47 characters, all
// alphanumeric) read as key material and turned a prose mention of
// `-----BEGIN ENCRYPTED PRIVATE KEY-----` into an error-severity leak.
//
// Base64 of random bytes mixes both cases AND digits; a CamelCase identifier
// has no digits, and a hex digest has no upper case. For 40 random base64
// characters the chance of containing no digit at all is about 4e-6, so
// requiring all three classes costs nothing in recall.
func looksLikePEMBody(line []byte) bool {
	for _, run := range pemBodyRunRe.FindAll(line, -1) {
		var digit, upper, lower bool
		for _, c := range run {
			switch {
			case c >= '0' && c <= '9':
				digit = true
			case c >= 'A' && c <= 'Z':
				upper = true
			case c >= 'a' && c <= 'z':
				lower = true
			}
		}
		if digit && upper && lower {
			return true
		}
	}
	return false
}

// pemMetadataRe matches the RFC 1421 headers an encrypted PEM puts between
// the BEGIN line and the body:
//
//	-----BEGIN RSA PRIVATE KEY-----
//	Proc-Type: 4,ENCRYPTED
//	DEK-Info: AES-128-CBC,8A7F…
//
//	MIIEow…
var pemMetadataRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*: `)

// pemBodyMaxLines bounds how far past the header we look, and
// pemBodyMaxOtherLines how many lines that are neither blank, metadata, nor
// body we tolerate before concluding the header was only a mention.
const (
	pemBodyMaxLines      = 12
	pemBodyMaxOtherLines = 2
)

// pemBodyFollows reports whether key material follows a PEM header.
//
// It reads the remainder of the header's own line first: an embedded literal
// puts the whole key there, `"-----BEGIN PRIVATE KEY-----\nMIIEow…"`, then
// walks the following lines, stepping over blank lines and RFC 1421 metadata
// headers so an ENCRYPTED key is not mistaken for prose.
// pemSameLineWindow is how much of the header's own line is read for key material.
const pemSameLineWindow = 16 << 10

func pemBodyFollows(content []byte, afterMatch int, following []byte) bool {
	lines := make([][]byte, 0, pemBodyMaxLines+1)
	if afterMatch < len(content) {
		// Bounded: a header repeated along a very long line would otherwise
		// re-read the whole rest of the line once per header. A key that sits on
		// the header's own line starts within the first few KiB (a 4096-bit key
		// is about 1.6 KiB of base64).
		rest := content[afterMatch:]
		if len(rest) > pemSameLineWindow {
			rest = rest[:pemSameLineWindow]
		}
		lines = append(lines, rest)
	}
	for _, l := range bytes.SplitN(following, []byte("\n"), pemBodyMaxLines+1) {
		lines = append(lines, l)
	}

	other := 0
	for i, raw := range lines {
		if i > pemBodyMaxLines {
			break
		}
		line := bytes.TrimSpace(raw)
		if looksLikePEMBody(line) {
			return true
		}
		if len(line) == 0 || pemMetadataRe.Match(line) {
			continue
		}
		if other++; other >= pemBodyMaxOtherLines {
			return false
		}
	}
	return false
}

func checkSecretsScan(ctx context.Context, root string, opts json.RawMessage) ([]Finding, error) {
	if !isGitRepo(root) {
		return []Finding{{
			Severity: SeverityInfo,
			Title:    "secrets_scan skipped (not a git repository)",
			Message:  "Project root has no .git/. Initialize git or run gates from inside a clone: the secrets gate uses 'git ls-files' to honour .gitignore.",
			FilePath: ".git",
		}}, nil
	}

	files, err := gitLsFiles(ctx, root)
	if err != nil {
		// Surface as a finding rather than aborting the whole batch; a
		// missing `git` binary or permission issue shouldn't kill checks
		// for the other gates.
		return []Finding{{
			Severity: SeverityWarning,
			Title:    "secrets_scan failed",
			Message:  fmt.Sprintf("Could not enumerate tracked files: %v", err),
			FilePath: ".git",
		}}, nil
	}

	scan := parseScanOptions(opts)
	out := []Finding{}
	for _, rel := range files {
		// Content-scan gate: honour the default data-file / backup-path
		// skips too, not just exclude_paths + fixtures. A credential-shaped
		// column in a .csv export or a shelved .bak snapshot is the file's
		// payload, not an embedded literal. Deliberately uses the
		// except-data-dirs variant: a real credential committed into a
		// dataset directory (data/, corpus/) is still a leak we must report.
		if scan.shouldSkipContentExceptDataDirs(rel) {
			continue
		}
		// Detection-rule files (YARA, …) contain secret patterns as the
		// payload of the rule: the file's reason to exist is the
		// pattern, not its leak. Skip outright.
		if isDetectionRuleFile(rel) {
			continue
		}
		// Tracked .env files are flagged regardless of content (the file
		// itself is the smell). .env.example / .env.template / .env.sample
		// are intentional and don't count.
		base := strings.ToLower(filepath.Base(rel))
		if base == ".env" {
			out = append(out, Finding{
				Severity: SeverityError,
				Title:    "Tracked .env file",
				Message:  fmt.Sprintf("%s is tracked in git. .env files typically hold secrets and shouldn't be committed. Move secrets to a vault and add .env to .gitignore.", rel),
				FilePath: rel + ":0:env_tracked",
			})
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

		relForLookup := rel
		overrides := collectContentOverrides(data)
		line := 1
		start := 0
		emit := func(content []byte, lineNum int, following []byte) {
			for _, p := range secretPatterns {
				verdict := judgeSecretLine(p, content, relForLookup, following)
				if verdict == verdictNone {
					continue
				}
				// An inline directive naming this rule replaces the finding
				// with the visible override_accepted record of why.
				if ov := overrides.lookup(lineNum, p.id); ov != nil {
					out = append(out, contentOverrideFinding("secrets_scan", rel, p.id, lineNum, ov))
					continue
				}
				severity := SeverityError
				if verdict == verdictExample {
					severity = SeverityInfo
				}
				msg := fmt.Sprintf("Possible %s in %s:%d. Verify, rotate if real, then purge it from git history (e.g. with git-filter-repo).", p.title, rel, lineNum)
				if verdict == verdictExample {
					msg = fmt.Sprintf("A string shaped like a %s in %s:%d fails GitHub's own checksum, so GitHub cannot have issued it: almost certainly a typed example. It is still listed in case the checksum rule ever changes.", p.title, rel, lineNum)
				}
				out = append(out, Finding{
					Severity: severity,
					Title:    p.title + " in tracked file",
					Message:  msg,
					FilePath: fmt.Sprintf("%s:%d:%s", rel, lineNum, p.id),
				})
			}
		}
		for i := 0; i < len(data); i++ {
			if data[i] == '\n' {
				emit(data[start:i], line, data[i+1:])
				line++
				start = i + 1
			}
		}
		if start < len(data) {
			emit(data[start:], line, nil)
		}
	}
	return out, nil
}

// isGitRepo accepts both a regular .git directory and the "gitdir: ..." file
// used by worktrees and submodules.
func isGitRepo(root string) bool {
	info, err := os.Stat(filepath.Join(root, ".git"))
	if err != nil {
		return false
	}
	return info.IsDir() || info.Mode().IsRegular()
}

func gitLsFiles(ctx context.Context, root string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "-z")
	stdout, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	parts := bytes.Split(stdout, []byte{0})
	files := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			files = append(files, string(p))
		}
	}
	return files, nil
}

// gitFileEntry describes one entry from `git ls-files -s -z`. Mode is the
// 6-digit octal git mode (100644 / 100755 / 120000 / 160000 / 040000),
// not a unix file mode: git only stores a coarse subset.
type gitFileEntry struct {
	Mode string
	Hash string
	Path string
}

// gitLsFilesWithMode runs `git ls-files -s -z` and returns parsed entries.
// Format: "<mode> <hash> <stage>\t<path>\0". The stage is always 0 in a
// non-merge state; we drop it.
func gitLsFilesWithMode(ctx context.Context, root string) ([]gitFileEntry, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "-s", "-z")
	stdout, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	parts := bytes.Split(stdout, []byte{0})
	out := make([]gitFileEntry, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		// Find the tab that separates the metadata triple from the path.
		tab := bytes.IndexByte(p, '\t')
		if tab < 0 {
			continue
		}
		meta := string(p[:tab])
		path := string(p[tab+1:])
		fields := bytes.Fields([]byte(meta))
		if len(fields) < 3 {
			continue
		}
		out = append(out, gitFileEntry{
			Mode: string(fields[0]),
			Hash: string(fields[1]),
			Path: path,
		})
	}
	return out, nil
}

// isDetectionRuleFile returns true for files that exist to declare
// detection patterns (YARA, …). These legitimately contain secret-like
// strings as the rule's payload: flagging them generates noise on
// every security/detection toolkit repo.
func isDetectionRuleFile(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".yar", ".yara", ".sigma":
		return true
	}
	// A YAML/JSON/Markdown file under a detection-rule directory carries the
	// pattern as its payload: a placeholder marker quoted as a regex in
	// `rules/VBC-056.yaml`, a cleartext-protocol probe in
	// `rules/vulnerability.json`, the prose describing either in
	// `docs/rules/VBC-056.md`. The marker is what the file is ABOUT.
	//
	// Requires both the directory and a rule-carrying extension, so a real
	// source file under rules/ (`rules/engine.go`) is never silenced.
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".yml", ".yaml", ".json", ".md", ".toml", ".conf":
	default:
		return false
	}
	// A file NAMED for the rule set is the same thing without the directory:
	// `rules.md`, `config/rules.yaml`, `signatures.json`.
	lowerBase := strings.ToLower(filepath.Base(rel))
	switch strings.TrimSuffix(lowerBase, strings.ToLower(filepath.Ext(lowerBase))) {
	case "rules", "ruleset", "signatures", "detections", "patterns":
		return true
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for i := 0; i < len(parts)-1; i++ {
		switch strings.ToLower(parts[i]) {
		case "rules", "signatures", "detections", "detection-rules", "sigs", "yara":
			return true
		}
	}
	return false
}

// isBinary uses the same heuristic git itself does: any NUL byte in the
// first 8 KiB means binary. Cheap and correct for text-vs-blob, but blind to
// formats whose header is ASCII: see isBinaryPath for the extension check
// that runs first.
func isBinary(data []byte) bool {
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

// sourceCodeExtensions covers files where a comment-prefixed line
// (`//`, `#`, `/*`, `*`, `--`, `;`) bearing a key-header string is
// almost always documentation about the parser/format, not committed
// key material. Used only for comment-context detection; quote-context
// detection now runs on every file because string-literal embedding
// of header markers is a cross-language pattern (YAML rule files,
// Astro/Vue/Svelte/HTML attributes, .md inline code, …).
var sourceCodeExtensions = map[string]bool{
	".go":     true,
	".rs":     true,
	".ts":     true,
	".tsx":    true,
	".js":     true,
	".jsx":    true,
	".mjs":    true,
	".cjs":    true,
	".py":     true,
	".rb":     true,
	".java":   true,
	".kt":     true,
	".kts":    true,
	".scala":  true,
	".cs":     true,
	".cpp":    true,
	".cc":     true,
	".c":      true,
	".h":      true,
	".hpp":    true,
	".php":    true,
	".swift":  true,
	".m":      true,
	".mm":     true,
	".dart":   true,
	".astro":  true,
	".vue":    true,
	".svelte": true,
	".html":   true,
	".htm":    true,
	".sql":    true,
	".sh":     true,
	".bash":   true,
	".zsh":    true,
	".ps1":    true,
	".lua":    true,
	".pl":     true,
	".r":      true,
	".jl":     true,
}

// sequentialRunFloor is how many consecutive characters make a string
// obviously hand-typed filler. Eight is long enough that no real credential
// has ever contained such a run by chance (probability ~62^-7 per position)
// and short enough to catch `abcdefgh…` and `01234567…`.
const sequentialRunFloor = 8

// hasSequentialRun reports whether s contains a run of at least
// sequentialRunFloor characters whose code points step by exactly +1 or -1.
//
// This is the hole the Shannon-entropy floor cannot cover: a fake token like
// `ghp_abcdefghijklmnopqrstuvwxyz0123456789` uses 36 distinct characters and
// therefore scores the MAXIMUM possible entropy (~5.17 bits/char), sailing
// past a 3.5 floor, while being the most obviously synthetic string a
// developer could type. Real credentials are drawn at random and effectively
// never contain a monotone run this long.
func hasSequentialRun(s string) bool {
	runes := []rune(s)
	if len(runes) < sequentialRunFloor {
		return false
	}
	asc, desc := 1, 1
	for i := 1; i < len(runes); i++ {
		switch runes[i] - runes[i-1] {
		case 1:
			asc++
			desc = 1
		case -1:
			desc++
			asc = 1
		default:
			asc, desc = 1, 1
		}
		if asc >= sequentialRunFloor || desc >= sequentialRunFloor {
			return true
		}
	}
	return false
}

// githubTokenChecksumValid reports whether a classic GitHub token
// (`gh[pousr]_` + 36 characters) carries the checksum GitHub puts in it: the
// last six characters are the CRC-32 (IEEE) of the preceding thirty, written in
// base 62 with the alphabet 0-9A-Za-z and left-padded with zeros.
//
// A token that fails it cannot have been issued, so it is not a credential. The
// check only ever LOWERS a finding to info, never drops it: where the algorithm
// is wrong the cost is a hidden-by-default entry, not a missed leak. Anything
// that is not exactly the classic shape reports true (treated as possibly real).
//
// Verified against a live OAuth token (`gho_`) on the author's machine, with only
// a boolean printed: it matched under this alphabet and under none of the five
// other combinations of alphabet and covered text tried. The other four prefixes
// are documented by GitHub as sharing the format and are not independently checked.
func githubTokenChecksumValid(tok string) bool {
	if len(tok) != 3+1+36 || tok[:2] != "gh" || !strings.ContainsRune("pousr", rune(tok[2])) || tok[3] != '_' {
		return true
	}
	body := tok[4:]
	sum := crc32.ChecksumIEEE([]byte(body[:30]))
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var enc [6]byte
	for k := 5; k >= 0; k-- {
		enc[k] = alphabet[sum%62]
		sum /= 62
	}
	return string(enc[:]) == body[30:]
}

type secretVerdict int

const (
	verdictNone    secretVerdict = iota // nothing worth reporting on the line
	verdictExample                      // shaped like a credential that cannot be one
	verdictReal                         // report at full severity
)

// maxSecretMatchesPerLine bounds the work on one line. Each judged match costs an
// entropy pass and, for a private-key header, a scan of the rest of the line, so a
// 2 MiB line of repeated headers was quadratic. Past the cap the rest of the line
// is not looked at: a real credential after sixty-four suppressed look-alikes on
// one line is a hostile or generated file, and the first sixty-four are still
// judged: more than the single match the gate judged before.
const maxSecretMatchesPerLine = 64

// judgeSecretLine judges every match of p on a line and returns the worst verdict,
// so a suppressed example in front of a real credential cannot hide it. It stops at
// the first real one. Shared by the working-tree and the history gate.
//
// A classic GitHub token whose checksum fails is an example, but only when the
// match is the whole token: the pattern takes 36 characters and stops, so a
// longer alphanumeric run is not the format being checked and stays real.
func judgeSecretLine(p secretPattern, content []byte, path string, following []byte) secretVerdict {
	verdict := verdictNone
	for _, idx := range p.re.FindAllIndex(content, maxSecretMatchesPerLine) {
		match := content[idx[0]:idx[1]]
		if secretMatchSuppressed(p, match, path, content, idx[0], following) {
			continue
		}
		if p.id == "github_pat_classic" && !githubTokenChecksumValid(string(match)) && !continuesAlnum(content, idx[1]) {
			verdict = verdictExample
			continue
		}
		return verdictReal
	}
	return verdict
}

func continuesAlnum(content []byte, end int) bool {
	if end >= len(content) {
		return false
	}
	c := content[end]
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
