// Package apply implements Dargah's transactional config apply — the
// safety contract the whole panel is built around:
//
//	backup -> write -> nginx -t -> reload -> (any failure: roll back)
//
// The previous files are copied aside before anything is touched, the
// new files are written atomically, nginx validates the result before
// it is reloaded (never restarted), and any failure restores the
// backups automatically. The command runner is injectable so the whole
// sequence is unit-testable without a real nginx.
package apply

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// File is one rendered config file to install.
type File struct {
	Path    string
	Content string
}

// Result describes what an apply did, step by step.
type Result struct {
	OK         bool
	Stage      string // backup | write | test | reload | done
	Message    string
	BackupDir  string
	Backups    []string
	Steps      []string
	RolledBack bool
}

// Runner executes a command and returns its combined output.
type Runner func(name string, args ...string) (string, error)

// Applier applies rendered files transactionally.
type Applier struct {
	TestCommand   []string // default ["nginx", "-t", "-q"]
	ReloadCommand []string // default ["nginx", "-s", "reload"]
	BackupDir     string
	// DryRun skips test/reload. Local development only.
	DryRun bool
	Run    Runner
	Now    func() time.Time
	// KeepBackups caps retained backup files (0 = keep all).
	KeepBackups int
}

func (a *Applier) testCommand() []string {
	if len(a.TestCommand) > 0 {
		return a.TestCommand
	}
	return []string{"nginx", "-t", "-q"}
}

func (a *Applier) reloadCommand() []string {
	if len(a.ReloadCommand) > 0 {
		return a.ReloadCommand
	}
	return []string{"nginx", "-s", "reload"}
}

func (a *Applier) runner() Runner {
	if a.Run != nil {
		return a.Run
	}
	return func(name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
}

func (a *Applier) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

type backupEntry struct {
	path       string // live path
	backupPath string // "" when the file did not exist before
}

// Apply installs files transactionally. It never leaves a half-applied
// or unvalidated config behind: on any failure after the first write,
// every file is restored from its backup (or removed if it is new).
func (a *Applier) Apply(files []File) Result {
	result := Result{BackupDir: a.BackupDir}
	if len(files) == 0 {
		result.Stage = "write"
		result.Message = "nothing to apply"
		return result
	}
	seen := map[string]bool{}
	for _, f := range files {
		if f.Path == "" || strings.TrimSpace(f.Content) == "" {
			result.Stage = "write"
			result.Message = fmt.Sprintf("refusing to apply empty config for %q", f.Path)
			return result
		}
		if seen[f.Path] {
			result.Stage = "write"
			result.Message = fmt.Sprintf("duplicate apply target %q", f.Path)
			return result
		}
		seen[f.Path] = true
	}

	// 1. Backup everything that exists today.
	entries, err := a.backup(files)
	if err != nil {
		result.Stage = "backup"
		result.Message = fmt.Sprintf("backup failed, nothing changed: %v", err)
		return result
	}
	for _, e := range entries {
		if e.backupPath != "" {
			result.Backups = append(result.Backups, e.backupPath)
		}
	}
	result.Steps = append(result.Steps, "backup")

	rollback := func(stage, message string) Result {
		a.rollback(entries)
		result.Steps = append(result.Steps, "rollback")
		result.OK = false
		result.Stage = stage
		result.Message = message
		result.RolledBack = true
		return result
	}

	// 2. Write the new files atomically.
	for _, f := range files {
		if err := writeAtomic(f.Path, f.Content); err != nil {
			return rollback("write", fmt.Sprintf("writing %s failed, rolled back: %v", f.Path, err))
		}
	}
	result.Steps = append(result.Steps, "write")

	// 3. Validate with nginx -t before anything goes live.
	if out, err := a.run(a.testCommand()); err != nil {
		result.Steps = append(result.Steps, "test:failed")
		return rollback("test", "nginx config test failed, rolled back to the previous config"+detail(out, err))
	}
	result.Steps = append(result.Steps, "test:ok")

	// 4. Reload (never restart) nginx.
	if out, err := a.run(a.reloadCommand()); err != nil {
		result.Steps = append(result.Steps, "reload:failed")
		res := rollback("reload", "nginx reload failed, rolled back to the previous config"+detail(out, err))
		// Best effort: make the restored config the live one again.
		if _, testErr := a.run(a.testCommand()); testErr == nil {
			if _, reloadErr := a.run(a.reloadCommand()); reloadErr == nil {
				res.Steps = append(res.Steps, "rollback-reload:ok")
			} else {
				res.Steps = append(res.Steps, "rollback-reload:failed")
			}
		}
		return res
	}
	result.Steps = append(result.Steps, "reload:ok")

	a.pruneBackups()
	result.OK = true
	result.Stage = "done"
	result.Message = "config backed up, written, validated and reloaded"
	return result
}

func (a *Applier) run(command []string) (string, error) {
	if a.DryRun {
		return "skipped (dry run)", nil
	}
	if len(command) == 0 {
		return "", fmt.Errorf("empty command")
	}
	return a.runner()(command[0], command[1:]...)
}

func detail(out string, err error) string {
	out = strings.TrimSpace(out)
	if out != "" {
		return ": " + out
	}
	if err != nil {
		return ": " + err.Error()
	}
	return ""
}

func (a *Applier) backup(files []File) ([]backupEntry, error) {
	entries := make([]backupEntry, 0, len(files))
	stamp := a.now().Format("20060102-150405")
	suffix := randomSuffix()
	for i, f := range files {
		entry := backupEntry{path: f.Path}
		content, err := os.ReadFile(f.Path)
		if err != nil {
			if os.IsNotExist(err) {
				entries = append(entries, entry)
				continue
			}
			return nil, err
		}
		if a.BackupDir == "" {
			return nil, fmt.Errorf("backup dir is not configured")
		}
		if err := os.MkdirAll(a.BackupDir, 0o755); err != nil {
			return nil, err
		}
		name := fmt.Sprintf("%s.%s-%s-%d.bak", filepath.Base(f.Path), stamp, suffix, i)
		entry.backupPath = filepath.Join(a.BackupDir, name)
		if err := writeAtomic(entry.backupPath, string(content)); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (a *Applier) rollback(entries []backupEntry) {
	for _, e := range entries {
		if e.backupPath == "" {
			_ = os.Remove(e.path)
			continue
		}
		content, err := os.ReadFile(e.backupPath)
		if err == nil {
			_ = writeAtomic(e.path, string(content))
		}
	}
}

func (a *Applier) pruneBackups() {
	if a.KeepBackups <= 0 || a.BackupDir == "" {
		return
	}
	matches, err := filepath.Glob(filepath.Join(a.BackupDir, "*.bak"))
	if err != nil || len(matches) <= a.KeepBackups {
		return
	}
	sort.Slice(matches, func(i, j int) bool {
		fi, _ := os.Stat(matches[i])
		fj, _ := os.Stat(matches[j])
		if fi == nil || fj == nil {
			return matches[i] < matches[j]
		}
		return fi.ModTime().Before(fj.ModTime())
	})
	for _, old := range matches[:len(matches)-a.KeepBackups] {
		_ = os.Remove(old)
	}
}

func writeAtomic(path, content string) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".dargah-apply-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func randomSuffix() string {
	b := make([]byte, 3)
	if _, err := rand.Read(b); err != nil {
		return "000000"
	}
	return hex.EncodeToString(b)
}
