package setup

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

func runCommand(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// prompter is the interactive question layer. Secrets go through
// readSecret (terminal no-echo in the CLI) and are never echoed back.
type prompter struct {
	in         *bufio.Reader
	out        io.Writer
	readSecret func(prompt string) (string, error)
}

func (p *prompter) line() (string, error) {
	s, err := p.in.ReadString('\n')
	if err != nil && s == "" {
		return "", fmt.Errorf("input closed; setup cancelled, nothing was changed")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func (p *prompter) ask(label, def string) (string, error) {
	for {
		if def != "" {
			fmt.Fprintf(p.out, "%s [%s]: ", label, def)
		} else {
			fmt.Fprintf(p.out, "%s: ", label)
		}
		s, err := p.line()
		if err != nil {
			return "", err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			s = def
		}
		if s == "" {
			fmt.Fprintln(p.out, "  a value is required")
			continue
		}
		return s, nil
	}
}

func (p *prompter) askPort(label string, def int) (int, error) {
	for {
		s, err := p.ask(label, strconv.Itoa(def))
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			fmt.Fprintln(p.out, "  enter a port between 1 and 65535")
			continue
		}
		return n, nil
	}
}

func (p *prompter) askYesNo(label string, def bool) (bool, error) {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for {
		fmt.Fprintf(p.out, "%s %s: ", label, hint)
		s, err := p.line()
		if err != nil {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		default:
			fmt.Fprintln(p.out, "  answer y or n")
		}
	}
}

func (p *prompter) askChoice(label string, choices map[string]string, def string) (string, error) {
	for {
		s, err := p.ask(label, def)
		if err != nil {
			return "", err
		}
		if v, ok := choices[strings.ToLower(s)]; ok {
			return v, nil
		}
		fmt.Fprintln(p.out, "  enter 1 or 2")
	}
}

func (p *prompter) askSecret(label string) (string, error) {
	if p.readSecret != nil {
		s, err := p.readSecret(label + ": ")
		if err != nil {
			return "", err
		}
		return strings.TrimRight(s, "\r\n"), nil
	}
	fmt.Fprintf(p.out, "%s: ", label)
	return p.line()
}

// askPassword reads the panel password twice, hidden, enforcing the
// minimum length. It is never printed or logged.
func (p *prompter) askPassword() (string, error) {
	for {
		pw, err := p.askSecret("Panel password (at least 8 characters)")
		if err != nil {
			return "", err
		}
		if len(pw) < 8 {
			fmt.Fprintln(p.out, "  password must be at least 8 characters")
			continue
		}
		again, err := p.askSecret("Panel password again")
		if err != nil {
			return "", err
		}
		if pw != again {
			fmt.Fprintln(p.out, "  passwords do not match; try again")
			continue
		}
		return pw, nil
	}
}

// askOptional is ask for values that may stay empty.
func (p *prompter) askOptional(label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(p.out, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(p.out, "%s: ", label)
	}
	s, err := p.line()
	if err != nil {
		return "", err
	}
	if s = strings.TrimSpace(s); s == "" {
		return def, nil
	}
	return s, nil
}
