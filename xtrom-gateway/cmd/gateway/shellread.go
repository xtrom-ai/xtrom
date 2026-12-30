// Reads a shell command line the way a shell does (quotes, heredocs, substitutions), for the checks in knownlocal.go.
// Mirrors readCommands in xtrom-sdk-ts/src/local/destructive.ts and xtrom_sdk/local/destructive.py.
package main

import "strings"

// shellCmd is one command: its words, and the heredoc or here-string text it reads.
type shellCmd struct{ words, stdin []string }

const shellMaxDepth = 4

func plainShellByte(c byte) bool {
	return isLower(c) || isUpper(c) || isDigitByte(c) || strings.IndexByte("_./:=@%+,~^*?[]!-", c) >= 0
}

// shellTick: the unescaped backtick at or after i, or -1.
func shellTick(src string, i int) int {
	for i < len(src) {
		switch src[i] {
		case '\\':
			i += 2
		case '`':
			return i
		default:
			i++
		}
	}
	return -1
}

// shellClosing: the bracket that closes the `$(` whose content starts at i, or -1.
func shellClosing(src string, i, level int) int {
	if level > 16 {
		return -1
	}
	count := 0
	for i < len(src) {
		switch src[i] {
		case '\\':
			i += 2
		case '\'':
			j := strings.IndexByte(src[i+1:], '\'')
			if j < 0 {
				return -1
			}
			i += j + 2
		case '"':
			if i = shellSkipDouble(src, i+1, level+1); i < 0 {
				return -1
			}
		case ')':
			if count == 0 {
				return i
			}
			count--
			i++
		case '(':
			count++
			i++
		default:
			i++
		}
	}
	return -1
}

func shellSkipDouble(src string, i, level int) int {
	for i < len(src) {
		switch {
		case src[i] == '\\':
			i += 2
		case src[i] == '"':
			return i + 1
		case src[i] == '$' && i+1 < len(src) && src[i+1] == '(':
			j := shellClosing(src, i+2, level+1)
			if j < 0 {
				return -1
			}
			i = j + 1
		case src[i] == '`':
			j := shellTick(src, i+1)
			if j < 0 {
				return -1
			}
			i = j + 1
		default:
			i++
		}
	}
	return -1
}

// shellDouble: the text of a double-quoted string (or an expanding heredoc) from i, and the index after it; the commands
// it runs are added to out.
func shellDouble(src string, i, depth int, out *[]*shellCmd, heredoc bool) (string, int, bool) {
	var text strings.Builder
	for i < len(src) {
		c := src[i]
		var nxt byte
		if i+1 < len(src) {
			nxt = src[i+1]
		}
		switch {
		case c == '\\' && i+1 < len(src):
			if strings.IndexByte("\"\\$`", nxt) >= 0 {
				text.WriteByte(nxt)
			} else if nxt != '\n' {
				text.WriteByte(c)
				text.WriteByte(nxt)
			}
			i += 2
		case c == '"' && !heredoc:
			return text.String(), i + 1, true
		case (c == '$' && nxt == '(') || c == '`':
			j := shellSubstitution(src, i, depth, out)
			if j < 0 {
				return "", 0, false
			}
			text.WriteString(src[i:j])
			i = j
		default:
			text.WriteByte(c)
			i++
		}
	}
	return text.String(), i, heredoc
}

// shellSubstitution reads `$(…)` or a backtick pair at i, adding its commands to out. The index after it, or -1.
func shellSubstitution(src string, i, depth int, out *[]*shellCmd) int {
	var j int
	var inner string
	if src[i] == '`' {
		if j = shellTick(src, i+1); j < 0 {
			return -1
		}
		inner = strings.ReplaceAll(src[i+1:j], "\\`", "`")
	} else {
		if j = shellClosing(src, i+2, 0); j < 0 {
			return -1
		}
		inner = src[i+2 : j]
	}
	nested, ok := readShell(inner, depth+1)
	if !ok {
		return -1
	}
	*out = append(*out, nested...)
	return j + 1
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigitByte(s[i]) {
			return false
		}
	}
	return true
}

type shellHeredoc struct {
	owner        *shellCmd
	delim        string
	dash, expand bool
}

// readShell: the simple commands in a shell command line; false when it doesn't parse (unbalanced, or nested too deep).
func readShell(src string, depth int) ([]*shellCmd, bool) {
	if depth > shellMaxDepth {
		return nil, false
	}
	var out []*shellCmd
	var buf strings.Builder
	var heredocs []shellHeredoc
	cur, inWord, i, n := &shellCmd{}, false, 0, len(src)
	skip := "" // what the next word is: a redirect's file ("drop"), or a here-string ("here")

	endWord := func() {
		if !inWord {
			return
		}
		word := buf.String()
		buf.Reset()
		inWord = false
		switch skip {
		case "here":
			cur.stdin = append(cur.stdin, word)
		case "":
			cur.words = append(cur.words, word)
		}
		skip = ""
	}
	endCommand := func() {
		endWord()
		skip = ""
		if len(cur.words) > 0 {
			out = append(out, cur)
		}
		cur = &shellCmd{}
	}

	for i < n {
		if j := i; plainShellByte(src[j]) {
			for j < n && plainShellByte(src[j]) {
				j++
			}
			buf.WriteString(src[i:j])
			inWord, i = true, j
			continue
		}
		c := src[i]
		var nxt byte
		if i+1 < n {
			nxt = src[i+1]
		}
		switch {
		case c == '\\':
			switch {
			case nxt == '\n':
				i += 2
			case strings.HasPrefix(src[i+1:], "\r\n"):
				i += 3
			default:
				if i+1 < n {
					buf.WriteByte(nxt)
				}
				inWord = true
				i += 2
			}
		case c == '\'':
			j := strings.IndexByte(src[i+1:], '\'')
			if j < 0 {
				return nil, false
			}
			buf.WriteString(src[i+1 : i+1+j])
			inWord = true
			i += j + 2
		case c == '$' && nxt == '\'':
			// `$'…'` can name a character by its code: marked with a NUL, not decoded.
			i += 2
			for i < n && src[i] != '\'' {
				if src[i] == '\\' && i+1 < n {
					i++
					switch src[i] {
					case 'n':
						buf.WriteByte('\n')
					case 't':
						buf.WriteByte('\t')
					case 'r':
						buf.WriteByte('\r')
					case '\\', '\'', '"':
						buf.WriteByte(src[i])
					default:
						buf.WriteByte(0)
						buf.WriteByte(src[i])
					}
				} else {
					buf.WriteByte(src[i])
				}
				i++
			}
			if i >= n {
				return nil, false
			}
			inWord = true
			i++
		case c == '"' || (c == '$' && nxt == '"'):
			from := i + 1
			if c == '$' {
				from++
			}
			text, j, ok := shellDouble(src, from, depth, &out, false)
			if !ok {
				return nil, false
			}
			buf.WriteString(text)
			inWord, i = true, j
		case (c == '$' && nxt == '(') || c == '`':
			j := shellSubstitution(src, i, depth, &out)
			if j < 0 {
				return nil, false
			}
			buf.WriteString(src[i:j])
			inWord, i = true, j
		case c == '#' && !inWord:
			if j := strings.IndexByte(src[i:], '\n'); j >= 0 {
				i += j
			} else {
				i = n
			}
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
			i++
		case c == '\n':
			endCommand()
			i++
			for _, h := range heredocs {
				var lines []string
				for i < n {
					j := n
					if k := strings.IndexByte(src[i:], '\n'); k >= 0 {
						j = i + k
					}
					line := strings.TrimRight(src[i:j], "\r")
					i = j + 1
					end := line
					if h.dash {
						end = strings.TrimLeft(line, "\t")
					}
					if end == h.delim {
						break
					}
					lines = append(lines, line)
				}
				text := strings.Join(lines, "\n")
				h.owner.stdin = append(h.owner.stdin, text)
				if h.expand {
					if _, _, ok := shellDouble(text, 0, depth, &out, true); !ok {
						return nil, false
					}
				}
			}
			heredocs = nil
		case c == '&' && nxt == '>':
			i++
		case c == '|':
			endCommand()
			i++
			if nxt == '|' {
				i++
			}
		case strings.IndexByte(";&()", c) >= 0:
			endCommand()
			i++
		case c == '<' || c == '>':
			if inWord && allDigits(buf.String()) { // `2>`: a file descriptor
				buf.Reset()
				inWord = false
			}
			endWord()
			switch {
			case strings.HasPrefix(src[i:], "<<<"):
				skip = "here"
				i += 3
			case strings.HasPrefix(src[i:], "<<"):
				i += 2
				dash := i < n && src[i] == '-'
				if dash {
					i++
				}
				for i < n && (src[i] == ' ' || src[i] == '\t') {
					i++
				}
				j := i
				for j < n && strings.IndexByte(" \t\r\n;&|<>()", src[j]) < 0 {
					j++
				}
				word := src[i:j]
				delim := strings.NewReplacer("'", "", `"`, "", `\`, "").Replace(word)
				heredocs = append(heredocs, shellHeredoc{owner: cur, delim: delim, dash: dash, expand: delim == word})
				i = j
			default:
				skip = "drop"
				i++
				for i < n && strings.IndexByte(">|&", src[i]) >= 0 {
					i++
				}
			}
		default:
			buf.WriteByte(c)
			inWord = true
			i++
		}
	}
	endCommand()
	return out, true
}
