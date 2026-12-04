package main

import (
	"context"
	"strings"
	"testing"
)

// findFindingByRule returns the first finding whose FilePath ends with
// `:<ruleID>`: the canonical way the gate marks each rule's output.
func findFindingByRule(fs []Finding, ruleID string) *Finding {
	for i := range fs {
		if strings.HasSuffix(fs[i].FilePath, ":"+ruleID) {
			return &fs[i]
		}
	}
	return nil
}

// directly drive evaluateDockerfileRules so we test the rule logic
// independent of git ls-files / option plumbing.
func runRules(t *testing.T, src string) []Finding {
	t.Helper()
	instrs := parseDockerfile(src)
	return evaluateDockerfileRules("Dockerfile", instrs, nil)
}

func TestDockerfile_FromUntagged(t *testing.T) {
	fs := runRules(t, "FROM node\n")
	if findFindingByRule(fs, "from_untagged") == nil {
		t.Fatalf("expected from_untagged, got: %+v", fs)
	}
}

// TestDockerfile_FromStageAliasNotUntagged locks in the FP fix: a second-stage
// `FROM builder` references an internal `AS builder` stage, which cannot carry a
// tag: the most common multi-stage idiom must not fire from_untagged.
func TestDockerfile_FromStageAliasNotUntagged(t *testing.T) {
	src := "FROM golang:1.22 AS builder\nRUN go build -o app\n\nFROM builder AS final\nUSER nobody\nCMD [\"app\"]\n"
	fs := runRules(t, src)
	if findFindingByRule(fs, "from_untagged") != nil {
		t.Errorf("FROM <stage-alias> must not fire from_untagged: %+v", fs)
	}
}

// TestDockerfile_HeredocBodyNotInstruction locks in the FP fix: BuildKit heredoc
// body lines are file/script data, not Dockerfile instructions: a `USER root`
// inside a heredoc must not fire user_root.
func TestDockerfile_HeredocBodyNotInstruction(t *testing.T) {
	src := "FROM alpine:3.19\nCOPY <<FILE /app/config.txt\nsetting=value\nUSER root\nFILE\nUSER appuser\n"
	fs := runRules(t, src)
	if findFindingByRule(fs, "user_root") != nil {
		t.Errorf("USER root inside a heredoc must not fire user_root: %+v", fs)
	}
}

func TestDockerfile_FromTaggedNoFinding(t *testing.T) {
	fs := runRules(t, "FROM node:20-alpine\nUSER nobody\nCMD [\"x\"]\n")
	if findFindingByRule(fs, "from_untagged") != nil {
		t.Errorf("tagged FROM should not fire from_untagged: %+v", fs)
	}
	if findFindingByRule(fs, "from_latest") != nil {
		t.Errorf("non-latest tag should not fire from_latest: %+v", fs)
	}
}

func TestDockerfile_FromLatest(t *testing.T) {
	fs := runRules(t, "FROM node:latest\n")
	if f := findFindingByRule(fs, "from_latest"); f == nil {
		t.Fatalf("expected from_latest, got: %+v", fs)
	} else if f.Severity != SeverityWarning {
		t.Errorf("severity = %q, want warning", f.Severity)
	}
}

// FROM with a digest is pinned by definition: must not fire either tag rule.
func TestDockerfile_FromDigestPinned(t *testing.T) {
	fs := runRules(t, "FROM node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
	if findFindingByRule(fs, "from_untagged") != nil {
		t.Errorf("digest pin must not fire from_untagged: %+v", fs)
	}
}

// --platform=linux/arm64 prefix and `AS stage` suffix must be stripped.
func TestDockerfile_FromWithPlatformAndStage(t *testing.T) {
	fs := runRules(t, "FROM --platform=linux/amd64 node:20-alpine AS build\n")
	if findFindingByRule(fs, "from_untagged") != nil {
		t.Errorf("platform+AS should not confuse the parser: %+v", fs)
	}
}

func TestDockerfile_AddInstruction(t *testing.T) {
	fs := runRules(t, "FROM node:20-alpine\nADD https://example.com/x.tgz /opt/\nUSER nobody\nCMD [\"x\"]\n")
	if f := findFindingByRule(fs, "add_instruction"); f == nil {
		t.Fatalf("expected add_instruction, got: %+v", fs)
	} else if f.Severity != SeverityInfo {
		t.Errorf("severity = %q, want info", f.Severity)
	}
}

func TestDockerfile_MissingUser(t *testing.T) {
	fs := runRules(t, "FROM node:20-alpine\nCMD [\"node\", \"server.js\"]\n")
	if findFindingByRule(fs, "missing_user") == nil {
		t.Fatalf("expected missing_user, got: %+v", fs)
	}
}

// USER must precede CMD; if it does, missing_user does NOT fire.
func TestDockerfile_UserPresentNoMissingFinding(t *testing.T) {
	fs := runRules(t, "FROM node:20-alpine\nUSER nobody\nCMD [\"node\", \"server.js\"]\n")
	if findFindingByRule(fs, "missing_user") != nil {
		t.Errorf("USER set: missing_user must not fire: %+v", fs)
	}
	if findFindingByRule(fs, "user_root") != nil {
		t.Errorf("USER nobody: user_root must not fire: %+v", fs)
	}
}

func TestDockerfile_UserRoot(t *testing.T) {
	fs := runRules(t, "FROM scratch\nUSER root\nCMD [\"/bin/x\"]\n")
	if findFindingByRule(fs, "user_root") == nil {
		t.Fatalf("expected user_root for USER root, got: %+v", fs)
	}
	fs = runRules(t, "FROM scratch\nUSER 0\nCMD [\"/bin/x\"]\n")
	if findFindingByRule(fs, "user_root") == nil {
		t.Fatalf("expected user_root for USER 0, got: %+v", fs)
	}
	fs = runRules(t, "FROM scratch\nUSER 0:0\nCMD [\"/bin/x\"]\n")
	if findFindingByRule(fs, "user_root") == nil {
		t.Fatalf("expected user_root for USER 0:0, got: %+v", fs)
	}
}

// Multi-stage: the missing-USER state resets per FROM.
func TestDockerfile_MultiStage(t *testing.T) {
	src := `FROM node:20 AS build
RUN npm ci
USER node
CMD ["node", "build"]

FROM node:20-alpine
CMD ["node", "server.js"]
`
	fs := runRules(t, src)
	// Stage 1 has USER → no missing_user. Stage 2 has none → exactly one
	// missing_user finding pinned to the stage-2 CMD.
	missing := []Finding{}
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":missing_user") {
			missing = append(missing, f)
		}
	}
	if len(missing) != 1 {
		t.Fatalf("expected 1 missing_user finding (stage 2 only), got %d: %+v", len(missing), fs)
	}
}

// Override comment must silence the rule and emit one info-level
// override_accepted finding instead.
func TestDockerfile_OverrideAccepted(t *testing.T) {
	src := "# l0git: ignore from_latest reason: dev base\nFROM node:latest\nUSER nobody\nCMD [\"x\"]\n"
	fs := runRules(t, src)
	if findFindingByRule(fs, "from_latest") != nil {
		t.Errorf("override should silence from_latest: %+v", fs)
	}
	found := false
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":override_from_latest") {
			found = true
			if f.Severity != SeverityInfo {
				t.Errorf("override_accepted severity = %q, want info", f.Severity)
			}
			if !strings.Contains(f.Message, "dev base") {
				t.Errorf("audit message must include the reason; got %q", f.Message)
			}
			break
		}
	}
	if !found {
		t.Errorf("expected override_from_latest audit finding, got: %+v", fs)
	}
}

// Override without `reason: …` is still accepted but bumped to warning so
// silent overrides stand out in the Problems pane.
func TestDockerfile_OverrideWithoutReasonIsWarning(t *testing.T) {
	src := "# l0git: ignore from_latest\nFROM node:latest\nUSER nobody\nCMD [\"x\"]\n"
	fs := runRules(t, src)
	for _, f := range fs {
		if strings.HasSuffix(f.FilePath, ":override_from_latest") {
			if f.Severity != SeverityWarning {
				t.Errorf("override-without-reason severity = %q, want warning", f.Severity)
			}
			return
		}
	}
	t.Errorf("expected override_from_latest finding, got: %+v", fs)
}

// Wildcard override silences every rule.
func TestDockerfile_WildcardOverride(t *testing.T) {
	src := "# l0git: ignore * reason: minimal scratch base\nFROM scratch\n"
	fs := runRules(t, src)
	for _, f := range fs {
		if !strings.Contains(f.FilePath, ":override_") {
			t.Errorf("wildcard must silence non-override findings, but got: %+v", f)
		}
	}
}

// suggest_when_missing produces one info finding when no Dockerfile is
// tracked, and nothing otherwise.
func TestDockerfile_SuggestWhenMissing(t *testing.T) {
	root := t.TempDir()
	gitInit(t, root)
	// Initial commit so git ls-files doesn't error on a fresh repo.
	mustWrite(t, "/dev/null", "") // no-op, just to exercise the helper
	runGit(t, root, "commit", "--allow-empty", "-q", "-m", "init")

	// Default behaviour: silent.
	fs, err := checkDockerfileLint(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("default should be silent on missing Dockerfile, got: %+v", fs)
	}

	// Opt-in: one info finding with the missed-opportunity message.
	opts := []byte(`{"suggest_when_missing": true}`)
	fs2, err := checkDockerfileLint(context.Background(), root, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs2) != 1 || fs2[0].Severity != SeverityInfo {
		t.Errorf("expected 1 info finding, got: %+v", fs2)
	}
}

// disabled_rules silences rules entirely (no override_accepted noise).
func TestDockerfile_DisabledRules(t *testing.T) {
	root := initRepoWithFiles(t, map[string]string{
		"Dockerfile": "FROM node:latest\nUSER nobody\nCMD [\"x\"]\n",
	})
	opts := []byte(`{"disabled_rules": ["from_latest"]}`)
	fs, err := checkDockerfileLint(context.Background(), root, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.Contains(f.FilePath, "from_latest") {
			t.Errorf("disabled rule must not appear (even as override_accepted): %+v", f)
		}
	}
}

// A stage built FROM an earlier stage starts with that stage's USER. The
// public-repo sweep did not contain this layout, but it is the commonest
// multi-stage shape there is, and a synthetic reproduction fired missing_user
// on a stage that runs as a non-root user.
func TestDockerfile_MissingUser_InheritedFromParentStage(t *testing.T) {
	cases := map[string]string{
		"direct parent": "FROM python:3.12-slim AS base\nRUN useradd -m app\nUSER app\n\n" +
			"FROM base AS production\nCOPY . /app\nCMD [\"python\", \"/app/main.py\"]\n",
		"chain of three": "FROM python:3.12-slim AS base\nUSER app\n" +
			"FROM base AS deps\nRUN pip install x\n" +
			"FROM deps AS final\nCMD [\"x\"]\n",
		"alias case differs": "FROM node:20 AS Base\nUSER node\nFROM base\nCMD [\"node\"]\n",
		"uid:gid form":       "FROM debian:12 AS base\nUSER 1000:1000\nFROM base AS run\nENTRYPOINT [\"/app\"]\n",
		"platform flag": "FROM --platform=linux/amd64 golang:1.22 AS base\nUSER nobody\n" +
			"FROM --platform=linux/amd64 base AS run\nCMD [\"/app\"]\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if f := findFindingByRule(runRules(t, src), "missing_user"); f != nil {
				t.Errorf("stage inherits a non-root USER, missing_user must not fire: %+v", f)
			}
		})
	}
}

// What inheritance must NOT excuse: every one of these runs as root.
func TestDockerfile_MissingUser_InheritanceDoesNotHideRoot(t *testing.T) {
	cases := map[string]string{
		"parent has no USER": "FROM python:3.12-slim AS base\nRUN pip install x\n" +
			"FROM base AS production\nCMD [\"x\"]\n",
		"parent sets USER root": "FROM python:3.12-slim AS base\nUSER root\n" +
			"FROM base AS production\nCMD [\"x\"]\n",
		"parent sets USER 0": "FROM python:3.12-slim AS base\nUSER 0\n" +
			"FROM base AS production\nCMD [\"x\"]\n",
		// USER comes AFTER the child's FROM in file order, so the child could
		// not have inherited it; nor can a forward reference exist in Docker.
		"registry image, not an alias": "FROM python:3.12-slim AS base\nUSER app\n" +
			"FROM python:3.12-slim AS production\nCMD [\"x\"]\n",
		"parent reverts to root": "FROM python:3.12-slim AS base\nUSER app\nUSER root\n" +
			"FROM base AS production\nCMD [\"x\"]\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if findFindingByRule(runRules(t, src), "missing_user") == nil {
				t.Errorf("stage runs as root, missing_user must fire")
			}
		})
	}
}

// A child that explicitly switches back to root is reported by user_root on
// its own line, and inheritance does not change that.
func TestDockerfile_UserRoot_InChildOfNonRootStage(t *testing.T) {
	src := "FROM python:3.12-slim AS base\nUSER app\nFROM base AS debug\nUSER root\nCMD [\"x\"]\n"
	if findFindingByRule(runRules(t, src), "user_root") == nil {
		t.Error("USER root in a child stage must still fire user_root")
	}
}

// Table-driven: which FROM forms fire from_untagged. `scratch` is Docker's
// reserved empty image and cannot carry a tag; a stage name, a lone variable
// reference and a digest pin are not untagged registry images either. Docker
// matches `scratch` case-sensitively (buildkit compares BaseName to "scratch"),
// so `SCRATCH` is an ordinary image name and stays reported.
func TestDockerfile_FromUntaggedForms(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want bool
	}{
		{"scratch", "FROM scratch\n", false},
		{"scratch with stage", "FROM scratch AS api\n", false},
		{"scratch with platform", "FROM --platform=linux/amd64 scratch\n", false},
		{"uppercase SCRATCH is not the reserved image", "FROM SCRATCH\n", true},
		{"scratch lookalike", "FROM scratchy\n", true},
		{"untagged image", "FROM ubuntu\n", true},
		{"untagged image with stage", "FROM ubuntu AS x\n", true},
		{"earlier stage", "FROM node:20 AS builder\nFROM builder\n", false},
		{"unknown stage name", "FROM builder\n", true},
		{"braced variable", "ARG BASE=node:20\nFROM ${BASE}\n", false},
		{"bare variable", "ARG BASE=node:20\nFROM $BASE\n", false},
		{"variable inside a path stays reported", "ARG REG\nFROM ${REG}/node\n", true},
		{"digest pin", "FROM node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n", false},
		{"tagged", "FROM node:20\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := findFindingByRule(runRules(t, c.src), "from_untagged") != nil
			if got != c.want {
				t.Errorf("from_untagged fired = %v, want %v for %q", got, c.want, c.src)
			}
		})
	}
}
