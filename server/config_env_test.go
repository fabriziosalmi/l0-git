package main

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// A configuration named by LGIT_CONFIG is the one that counts: the project's
// own .l0git.json cannot turn a check off.
func TestLGITConfigReplacesTheProjectConfig(t *testing.T) {
	root := emptyProject(t)
	mustWrite(t, filepath.Join(root, projectConfigFilename), `{"ignore":["readme_present"]}`)
	named := filepath.Join(t.TempDir(), "main.json")
	mustWrite(t, named, `{}`)
	t.Setenv(configEnv, named)

	res, err := RunChecks(context.Background(), newTestStore(t), root, "readme_present")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.GatesRun, "readme_present") || slices.Contains(res.GatesIgnored, "readme_present") {
		t.Fatalf("the project's own config turned the check off: run=%v ignored=%v", res.GatesRun, res.GatesIgnored)
	}
	if res.ConfigFile != named {
		t.Fatalf("config_file = %q, want %q", res.ConfigFile, named)
	}
}

func TestLGITConfigThatIsMissingIsAnError(t *testing.T) {
	t.Setenv(configEnv, filepath.Join(t.TempDir(), "nope.json"))
	_, err := loadProjectConfig(t.TempDir())
	if err == nil || errors.Is(err, ErrNoConfig) {
		t.Fatalf("got %v, want an error that is not ErrNoConfig", err)
	}
}

func TestConfigFileSaysWhatWasRead(t *testing.T) {
	root := emptyProject(t)
	store := newTestStore(t)
	res, err := RunChecks(context.Background(), store, root, "readme_present")
	if err != nil || res.ConfigFile != "" {
		t.Fatalf("without a config: config_file=%q err=%v", res.ConfigFile, err)
	}
	own := filepath.Join(root, projectConfigFilename)
	mustWrite(t, own, `{"ignore":["readme_present"]}`)
	res, err = RunChecks(context.Background(), store, root, "readme_present")
	if err != nil || res.ConfigFile != own || !slices.Contains(res.GatesIgnored, "readme_present") {
		t.Fatalf("with its own config: config_file=%q ignored=%v err=%v", res.ConfigFile, res.GatesIgnored, err)
	}
}
