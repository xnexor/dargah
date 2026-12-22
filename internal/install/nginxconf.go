package install

import (
	"fmt"
	"strings"
)

// Marker comments delimit the include blocks the installer owns inside
// nginx.conf. Everything between a BEGIN/END pair is ours to add or
// remove; everything else is the operator's and is never rewritten.
const (
	streamBegin  = "# BEGIN DARGAH stream"
	streamEnd    = "# END DARGAH stream"
	gatewayBegin = "# BEGIN DARGAH gateway"
	gatewayEnd   = "# END DARGAH gateway"
)

// structure is what the installer needs to know about an nginx.conf
// before it dares to edit it.
type structure struct {
	httpOpen  int  // index of the '{' opening the http block
	httpClose int  // index of the matching '}'
	hasStream bool // a top-level stream block already exists
}

// scanStructure walks nginx.conf tracking comments, quoted strings and
// brace depth, and locates the single top-level http block. Anything
// ambiguous — no http block, several http blocks, unbalanced braces —
// is an error: the installer must not guess at an operator's config.
func scanStructure(content string) (*structure, error) {
	st := &structure{httpOpen: -1, httpClose: -1}
	depth := 0
	httpBlocks := 0
	i := 0
	for i < len(content) {
		c := content[i]
		switch {
		case c == '#':
			// Comment runs to end of line.
			for i < len(content) && content[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			quote := c
			i++
			for i < len(content) && content[i] != quote {
				if content[i] == '\\' {
					i++
				}
				i++
			}
			i++ // closing quote (or EOF)
		case c == '{':
			depth++
			i++
		case c == '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("nginx.conf has unbalanced braces")
			}
			if depth == 0 && st.httpOpen >= 0 && st.httpClose < 0 {
				st.httpClose = i
			}
			i++
		case isWordChar(c):
			start := i
			for i < len(content) && isWordChar(content[i]) {
				i++
			}
			word := content[start:i]
			if depth == 0 && (word == "http" || word == "stream") {
				// A block directive: the next non-space, non-comment
				// character must be '{'. ("http" also appears inside
				// words like http2 only as a full word here, and as a
				// parameter it is never followed by '{'.)
				j := skipSpaceAndComments(content, i)
				if j < len(content) && content[j] == '{' {
					if word == "stream" {
						st.hasStream = true
					} else {
						httpBlocks++
						st.httpOpen = j
						st.httpClose = -1
					}
				}
			}
		default:
			i++
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("nginx.conf has unbalanced braces")
	}
	if httpBlocks == 0 {
		return nil, fmt.Errorf("nginx.conf has no http block; refusing to guess where the gateway include belongs")
	}
	if httpBlocks > 1 {
		return nil, fmt.Errorf("nginx.conf has %d http blocks; refusing to guess which one is live", httpBlocks)
	}
	if st.httpClose < 0 {
		return nil, fmt.Errorf("nginx.conf http block is not closed")
	}
	return st, nil
}

func isWordChar(c byte) bool {
	return c == '_' || c == '-' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9')
}

func skipSpaceAndComments(content string, i int) int {
	for i < len(content) {
		c := content[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '#' {
			for i < len(content) && content[i] != '\n' {
				i++
			}
			continue
		}
		break
	}
	return i
}

// HasIncludes reports whether both marker blocks are present.
func HasIncludes(content string) bool {
	return strings.Contains(content, streamBegin) &&
		strings.Contains(content, gatewayBegin)
}

// includePresent reports whether path is already included, either in
// our marker block or by an operator-written include line.
func includePresent(content, path string) bool {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "include "+path+";" {
			return true
		}
	}
	return false
}

// AddIncludes inserts the stream include at top level and the gateway
// include inside the http block, each wrapped in markers. It is
// idempotent: includes that are already present are not duplicated.
// It refuses (error, no output) when the config structure is ambiguous
// or a stream block already exists, because nginx allows only one
// stream block and ours would collide with it.
func AddIncludes(content, streamPath, gatewayPath string) (string, bool, error) {
	if err := validateMarkers(content); err != nil {
		return "", false, err
	}
	st, err := scanStructure(content)
	if err != nil {
		return "", false, err
	}
	needStream := !includePresent(content, streamPath)
	needGateway := !includePresent(content, gatewayPath)
	if !needStream && !needGateway {
		return content, false, nil
	}
	if needStream && st.hasStream && !strings.Contains(content, streamBegin) {
		return "", false, fmt.Errorf(
			"nginx.conf already has a stream block; nginx allows only one, so add `include %s;` inside it manually or remove that block first",
			streamPath)
	}

	out := content
	// Gateway first: inserting inside http shifts later indexes, so do
	// it before appending the stream block at the end of the file.
	if needGateway {
		block := "    " + gatewayBegin + "\n" +
			"    include " + gatewayPath + ";\n" +
			"    " + gatewayEnd + "\n"
		// Insert just before the closing brace of http, on its own line.
		insertAt := st.httpClose
		prefix := out[:insertAt]
		if !strings.HasSuffix(prefix, "\n") {
			prefix += "\n"
		}
		out = prefix + block + out[insertAt:]
	}
	if needStream {
		if !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += "\n" + streamBegin + "\n" +
			"include " + streamPath + ";\n" +
			streamEnd + "\n"
	}
	return out, true, nil
}

// validateMarkers checks that every BEGIN marker has its matching END
// marker, in order, with no nesting or stray END. A hand-edited or
// corrupted marker must stop the installer cold: guessing where a
// block ends could delete half of nginx.conf.
func validateMarkers(content string) error {
	open := ""
	for _, line := range strings.Split(content, "\n") {
		switch strings.TrimSpace(line) {
		case streamBegin, gatewayBegin:
			if open != "" {
				return fmt.Errorf("nginx.conf has nested DARGAH markers (%q inside %q); refusing to edit it — fix the markers manually", strings.TrimSpace(line), open)
			}
			open = strings.TrimSpace(line)
		case streamEnd, gatewayEnd:
			want := streamBegin
			if strings.TrimSpace(line) == gatewayEnd {
				want = gatewayBegin
			}
			if open == "" {
				return fmt.Errorf("nginx.conf has %q without a matching BEGIN marker; refusing to edit it — fix the markers manually", strings.TrimSpace(line))
			}
			if open != want {
				return fmt.Errorf("nginx.conf DARGAH markers are mismatched (%q closed by %q); refusing to edit it — fix the markers manually", open, strings.TrimSpace(line))
			}
			open = ""
		}
	}
	if open != "" {
		return fmt.Errorf("nginx.conf has %q without its END marker; refusing to edit it — fix the markers manually", open)
	}
	return nil
}

// RemoveIncludes deletes both marker blocks. Operator-written includes
// outside the markers are left alone. Broken markers are an error and
// nothing is removed.
func RemoveIncludes(content string) (string, bool, error) {
	if err := validateMarkers(content); err != nil {
		return content, false, err
	}
	lines := strings.SplitAfter(content, "\n")
	var kept []string
	removed := false
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case streamBegin, gatewayBegin:
			inBlock = true
			removed = true
			continue
		case streamEnd, gatewayEnd:
			inBlock = false
			continue
		}
		if inBlock {
			continue
		}
		kept = append(kept, line)
	}
	if !removed {
		return content, false, nil
	}
	out := strings.Join(kept, "")
	// Collapse the blank line pair the stream block left at EOF.
	out = strings.TrimRight(out, "\n") + "\n"
	return out, true, nil
}
