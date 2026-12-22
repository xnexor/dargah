//go:build linux

package main

import (
	"bufio"
	"os"
	"syscall"
	"unsafe"
)

// readPasswordLine reads one line from stdin with terminal echo disabled
// when stdin is a terminal, so `set-password` never shows the password
// on screen. Piped input is read as-is.
func readPasswordLine() (string, error) {
	fd := os.Stdin.Fd()
	var oldState termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, tcgets, uintptr(unsafe.Pointer(&oldState))); errno != 0 {
		// Not a terminal (pipe/file): nothing to hide.
		return bufio.NewReader(os.Stdin).ReadString('\n')
	}
	newState := oldState
	newState.Lflag &^= echoFlag
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, tcsets, uintptr(unsafe.Pointer(&newState))); errno != 0 {
		return bufio.NewReader(os.Stdin).ReadString('\n')
	}
	defer syscall.Syscall(syscall.SYS_IOCTL, fd, tcsets, uintptr(unsafe.Pointer(&oldState)))
	return bufio.NewReader(os.Stdin).ReadString('\n')
}

const (
	tcgets   = 0x5401 // TCGETS
	tcsets   = 0x5402 // TCSETS
	echoFlag = 0x0008 // ECHO
)

// termios mirrors the Linux kernel struct (asm-generic).
type termios struct {
	Iflag  uint32
	Oflag  uint32
	Cflag  uint32
	Lflag  uint32
	Line   byte
	Cc     [32]byte
	Ispeed uint32
	Ospeed uint32
}
