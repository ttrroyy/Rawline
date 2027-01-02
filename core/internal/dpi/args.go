// Package dpi gets a connection past a filter without a server: the tricks of ByeDPI on ordinary sockets, the packet
// engine of zapret2 run beside the core, and Telegram inside a WebSocket.
package dpi

import (
	"errors"
	"strings"
)

const maxStrategy = 64 << 10

// batCommand takes the start line of a .bat or .cmd out of everything around it.
func batCommand(text string) string {
	lower := strings.ToLower(text)
	at := -1
	for _, name := range []string{"winws2.exe", "winws.exe", "nfqws2", "ciadpi.exe", "ciadpi"} {
		if at = strings.Index(lower, name); at >= 0 {
			at += len(name)
			break
		}
	}
	if at < 0 || !strings.Contains(lower, "@echo") && !strings.Contains(text, "^") {
		return text
	}
	rest := strings.TrimPrefix(text[at:], `"`)
	var out []string
	for _, line := range strings.Split(rest, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		more := strings.HasSuffix(line, "^")
		out = append(out, strings.TrimSpace(strings.TrimSuffix(line, "^")))
		if !more {
			break
		}
	}
	return strings.Join(out, "\n")
}

// splitArgs reads a command line: quotes of both kinds, a caret or a backslash at the end of a line, # comments on lines of their own.
func splitArgs(text string) ([]string, error) {
	if len(text) > maxStrategy {
		return nil, errors.New("the strategy is too long")
	}
	var args []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "^" || line == `\` || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "::") {
			continue
		}
		line = strings.TrimSuffix(line, " ^")
		line = strings.TrimSuffix(line, ` \`)
		var word strings.Builder
		var quote rune
		started := false
		for _, r := range line {
			switch {
			case quote != 0:
				if r == quote {
					quote = 0
				} else {
					word.WriteRune(r)
				}
			case r == '"' || r == '\'':
				quote, started = r, true
			case r == ' ' || r == '\t':
				if started {
					args = append(args, word.String())
					word.Reset()
					started = false
				}
			default:
				word.WriteRune(r)
				started = true
			}
		}
		if quote != 0 {
			return nil, errors.New("a quote is not closed")
		}
		if started {
			args = append(args, word.String())
		}
	}
	return args, nil
}

func joinArgs(args []string) string {
	var out strings.Builder
	for i, arg := range args {
		if i > 0 {
			if args[i-1] == "--new" || strings.HasPrefix(args[i-1], "--new=") {
				out.WriteByte('\n')
			} else {
				out.WriteByte(' ')
			}
		}
		if arg == "" || strings.ContainsAny(arg, " \t'") {
			out.WriteString(`"` + arg + `"`)
		} else {
			out.WriteString(arg)
		}
	}
	return out.String()
}
