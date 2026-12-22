package apply

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRunner struct {
	calls    []string
	outcomes []error
}

func (f *fakeRunner) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if len(f.outcomes) == 0 {
		return "", nil
	}
	err := f.outcomes[0]
	f.outcomes = f.outcomes[1:]
	if err != nil {
		return "simulated failure output", err
	}
	return "", nil
}

func setup(t *testing.T, outcomes []error) (*Applier, *fakeRunner, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	stream := filepath.Join(dir, "stream.conf")
	gateway := filepath.Join(dir, "gateway.conf")
	if err := os.WriteFile(stream, []byte("old stream\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gateway, []byte("old gateway\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{outcomes: outcomes}
	applier := &Applier{
		TestCommand:   []string{"nginx", "-t", "-q"},
		ReloadCommand: []string{"nginx", "-s", "reload"},
		BackupDir:     filepath.Join(dir, "backups"),
		Run:           runner.run,
	}
	return applier, runner, dir, stream, gateway
}

func files(stream, gateway string) []File {
	return []File{
		{Path: stream, Content: "new stream\n"},
		{Path: gateway, Content: "new gateway\n"},
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplySuccessBackupsTestsThenReloads(t *testing.T) {
	applier, runner, _, stream, gateway := setup(t, []error{nil, nil})
	result := applier.Apply(files(stream, gateway))
	if !result.OK {
		t.Fatalf("apply failed: %+v", result)
	}
	if read(t, stream) != "new stream\n" || read(t, gateway) != "new gateway\n" {
		t.Fatal("new config not installed")
	}
	wantCalls := []string{"nginx -t -q", "nginx -s reload"}
	if strings.Join(runner.calls, "|") != strings.Join(wantCalls, "|") {
		t.Fatalf("calls = %v, want %v", runner.calls, wantCalls)
	}
	if len(result.Backups) != 2 {
		t.Fatalf("expected 2 backups, got %v", result.Backups)
	}
	contents := read(t, result.Backups[0]) + read(t, result.Backups[1])
	if !strings.Contains(contents, "old stream") || !strings.Contains(contents, "old gateway") {
		t.Fatalf("backups do not hold the old config: %q", contents)
	}
	if result.Steps[0] != "backup" {
		t.Fatalf("first step must be backup, got %v", result.Steps)
	}
}

func TestApplyTestFailureRollsBackWithoutReload(t *testing.T) {
	applier, runner, _, stream, gateway := setup(t, []error{errors.New("syntax error")})
	result := applier.Apply(files(stream, gateway))
	if result.OK || result.Stage != "test" || !result.RolledBack {
		t.Fatalf("unexpected result: %+v", result)
	}
	if read(t, stream) != "old stream\n" || read(t, gateway) != "old gateway\n" {
		t.Fatal("config not rolled back")
	}
	if len(runner.calls) != 1 {
		t.Fatalf("reload must not run after a failed test, calls=%v", runner.calls)
	}
}

func TestApplyReloadFailureRollsBackAndReloadsOld(t *testing.T) {
	applier, runner, _, stream, gateway := setup(t, []error{nil, errors.New("no master process"), nil, nil})
	result := applier.Apply(files(stream, gateway))
	if result.OK || result.Stage != "reload" || !result.RolledBack {
		t.Fatalf("unexpected result: %+v", result)
	}
	if read(t, stream) != "old stream\n" || read(t, gateway) != "old gateway\n" {
		t.Fatal("config not rolled back")
	}
	if len(runner.calls) != 4 {
		t.Fatalf("expected test, reload, test, reload; calls=%v", runner.calls)
	}
}

func TestApplyFirstTimeWithoutExistingFilesRollsBackToNothing(t *testing.T) {
	dir := t.TempDir()
	stream := filepath.Join(dir, "stream.conf")
	runner := &fakeRunner{outcomes: []error{errors.New("bad config")}}
	applier := &Applier{BackupDir: filepath.Join(dir, "backups"), Run: runner.run}
	result := applier.Apply([]File{{Path: stream, Content: "broken\n"}})
	if result.OK || !result.RolledBack {
		t.Fatalf("unexpected result: %+v", result)
	}
	if _, err := os.Stat(stream); !os.IsNotExist(err) {
		t.Fatal("new file should have been removed on rollback")
	}
	if len(result.Backups) != 0 {
		t.Fatalf("no backups expected, got %v", result.Backups)
	}
}

func TestApplyRefusesEmptyConfig(t *testing.T) {
	applier, runner, _, stream, _ := setup(t, nil)
	result := applier.Apply([]File{{Path: stream, Content: "  \n"}})
	if result.OK {
		t.Fatal("empty config applied")
	}
	if len(runner.calls) != 0 {
		t.Fatal("no command should run for a refused apply")
	}
	if read(t, stream) != "old stream\n" {
		t.Fatal("existing config touched")
	}
}
