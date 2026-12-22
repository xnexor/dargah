//go:build !linux

package main

import (
	"bufio"
	"os"
)

// readPasswordLine reads one line from stdin. Echo disabling is only
// implemented on Linux (the deployment target); elsewhere the operator
// should prefer the DARGAH_PANEL_PASSWORD environment variable.
func readPasswordLine() (string, error) {
	return bufio.NewReader(os.Stdin).ReadString('\n')
}
