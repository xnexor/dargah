// Package fakesite holds the decoy website shipped inside the binary.
//
// It is an ordinary-looking small studio site with no reference to
// Dargah or the panel. The installer writes it only into an empty
// directory and never overwrites operator files.
package fakesite

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

//go:embed assets
var assets embed.FS

// Files returns the embedded file names, sorted.
func Files() ([]string, error) {
	entries, err := assets.ReadDir("assets")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// Install writes the site into dir if dir is missing or empty. It
// reports whether it installed anything; a non-empty directory is left
// completely untouched.
func Install(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if len(entries) > 0 {
		return false, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	names, err := Files()
	if err != nil {
		return false, err
	}
	for _, name := range names {
		data, err := assets.ReadFile("assets/" + name)
		if err != nil {
			return false, err
		}
		dest := filepath.Join(dir, name)
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			return false, fmt.Errorf("write fake site file %s: %w", dest, err)
		}
	}
	return true, nil
}
