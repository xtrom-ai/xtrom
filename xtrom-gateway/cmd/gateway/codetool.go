// Tools that run a command or code they are given, and how their arguments are judged. Identical to is_code_tool,
// looks_like_secret_arg (xtrom.core) and key_like (xtrom.key_like): shared vectors in xtrom-engine/command_golden.json.
package main

import (
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

func wordSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

var (
	codeToolWords = wordSet("bash sh zsh shell terminal powershell pwsh cmd command exec eval repl python ipython interpreter " +
		"jupyter ssh script javascript nodejs kubectl")
	runWords = wordSet("run execute evaluate")
	runWhat  = wordSet("code program snippet cell")
	codeArgs = wordSet("command commands cmd shell_command command_line script code source")
)

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

// nameWords splits a tool name on separators, digits and camelCase ("SSHExec" is ssh, exec), lower-cased.
func nameWords(tool string) []string {
	tool = strings.TrimPrefix(tool, "mcp:")
	var out []string
	for i := 0; i < len(tool); {
		j := i
		switch c := tool[i]; {
		case isUpper(c):
			for j < len(tool) && isUpper(tool[j]) {
				j++
			}
			if j < len(tool) && isLower(tool[j]) {
				if j-1 > i {
					j-- // the last capital starts the next word
				} else {
					for j < len(tool) && isLower(tool[j]) {
						j++
					}
				}
			}
		case isLower(c):
			for j < len(tool) && isLower(tool[j]) {
				j++
			}
		case isDigitByte(c):
			for j < len(tool) && isDigitByte(tool[j]) {
				j++
			}
		default:
			i++
			continue
		}
		out = append(out, strings.ToLower(tool[i:j]))
		i = j
	}
	return out
}

func anyWord(words []string, in map[string]bool) bool {
	for _, w := range words {
		if in[w] {
			return true
		}
	}
	return false
}

// isCodeTool: whether a tool runs a command or code it is given, judged by its name.
func isCodeTool(tool string) bool {
	words := nameWords(tool)
	if len(words) == 0 || readPrefixes[words[0]] {
		return false
	}
	return anyWord(words, codeToolWords) || (anyWord(words, runWords) && anyWord(words, runWhat))
}

// looksLikeSecretArg is looksLikeSecret for one argument of a call. A command or a script is mostly code, search patterns
// and paths, which read as random when judged as values, so its runs of key characters are judged instead (keyLike).
func looksLikeSecretArg(tool, name, s string) bool {
	if !codeArgs[strings.ToLower(name)] || !isCodeTool(tool) {
		return looksLikeSecret(s)
	}
	for _, rx := range secretRx {
		if rx.MatchString(s) {
			return true
		}
	}
	leaves, ok := jsonLeaves(s)
	if !ok {
		leaves = []string{s}
	}
	for _, leaf := range leaves {
		if keyLike(leaf) {
			return true
		}
	}
	return false
}

var (
	// Arguments that hold a shell's command line, and the ones beside it that can't change what it runs.
	shellArgs     = wordSet("command cmd shell_command command_line")
	shellSideArgs = wordSet("description justification timeout timeout_ms timeout_seconds run_in_background")
	shellDirArgs  = wordSet("cwd workdir working_dir working_directory workingdirectory directory dir path folder chdir") // parity: hook.SHELL_DIR_ARGS
	shellDirRx    = regexp.MustCompile(`^[A-Za-z0-9_./~ -]*$`)
	shellTools    = wordSet("bash sh zsh shell terminal command exec")
	otherCode     = wordSet("powershell pwsh cmd eval repl python ipython interpreter jupyter ssh script javascript nodejs kubectl sql")
)

// localCall judges a call to a shell tool: "local" when its command only does ordinary local work, "read" when it only
// reads from GitHub, "" for anything else, any other tool, and any argument that isn't known.
func localCall(tool string, args map[string]any) string {
	words := nameWords(tool)
	if !isCodeTool(tool) || !anyWord(words, shellTools) || anyWord(words, otherCode) {
		return ""
	}
	command, found := "", false
	var folders []string
	for k, v := range args {
		switch name := strings.ToLower(k); {
		case shellArgs[name]:
			line, ok := commandLine(v)
			if !ok || found {
				return ""
			}
			command, found = line, true
		case shellSideArgs[name]:
		case shellDirArgs[name]:
			dir, ok := v.(string)
			if !ok || !shellDirRx.MatchString(dir) {
				return ""
			}
			if strings.TrimSpace(dir) != "" && !slices.Contains(folders, dir) {
				folders = append(folders, dir)
			}
		default:
			return ""
		}
	}
	if !found {
		return ""
	}
	slices.Sort(folders)
	// The gateway doesn't know the agent's folder: the file system counts as the project (see shellWritesUnsafe).
	return judgeLocalWithin(withShellDir(command, folders), "/", judgeBudget)
}

// withShellDir: the line a shell would run in that folder, `cd '<dir>' && <command>`, so the command is judged where it
// runs: `echo x > pre-commit` in `.git/hooks` writes a git hook (parity: hook.with_shell_dir).
func withShellDir(command string, folders []string) string {
	prefix := ""
	for _, folder := range folders {
		prefix += "cd '" + strings.ReplaceAll(folder, "'", `'\''`) + "' && "
	}
	return prefix + command
}

// judgeBudget: how long a command line may take to judge before it counts as not local (it waits for a person). The
// checks are linear and the line is capped at shellMaxLen, so this is a backstop, the hooks' time budget's equal.
const judgeBudget = 2 * time.Second

// judgeLocalWithin: judgeLocalIn, or "" when it hasn't finished in d. A late judgement finishes on its own and is
// dropped.
func judgeLocalWithin(command, start string, d time.Duration) string {
	done := make(chan string, 1)
	go func() { done <- judgeLocalIn(command, start) }()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case verdict := <-done:
		return verdict
	case <-timer.C:
		return ""
	}
}

// commandLine: the command line in a shell tool's argument, a string or ["bash", "-lc", "…"].
func commandLine(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case []any:
		if len(x) != 3 || (x[0] != "bash" && x[0] != "sh" && x[0] != "zsh") || (x[1] != "-c" && x[1] != "-lc") {
			return "", false
		}
		line, ok := x[2].(string)
		return line, ok
	}
	return "", false
}

const protectedWriteReason = "the session has read outside content; this call writes a file that decides what runs next " +
	"(git's own files, shell startup files, ssh, a folder on PATH, a virtual environment, agent or package manager config) " +
	"or one its command works out, so it needs approval"

var (
	// Words in a tool's name that say it writes, moves or makes files (parity: the hooks' Write, Edit, MultiEdit,
	// NotebookEdit, which every agent's file tools map to).
	fileWriteWords = wordSet("write edit editor create save put append patch replace move rename copy mkdir touch update " +
		"upload insert apply notebook multi download link symlink extract unzip untar overwrite modify new add set store " +
		"generate output dump export install mv cp ln")
)

// writesProtectedFile: a file tool's call that writes one of the files that decide what trusted programs run (the
// hooks' write_config): any argument, nested or JSON-encoded, or a file a patch names. After outside content it waits
// for a person, as in the SDK hooks.
func writesProtectedFile(tool string, args map[string]Arg) bool {
	if line, ok := shellLine(tool, args); ok {
		return shellWritesUnsafe(line)
	}
	if !anyWord(nameWords(tool), fileWriteWords) {
		return false
	}
	for k, a := range args {
		v := a.Raw
		if v == nil {
			v = a.Value
		}
		if protectedWriteIn(v, k) {
			return true
		}
	}
	return false
}

// shellLine: a shell tool's command line as the shell runs it, in the folders its arguments name; false for any other
// tool. A shell tool's line that can't be read is still one (its writes can't be judged: shellWritesUnsafe says so).
func shellLine(tool string, args map[string]Arg) (string, bool) {
	words := nameWords(tool)
	if !isCodeTool(tool) || !anyWord(words, shellTools) || anyWord(words, otherCode) {
		return "", false
	}
	command, found := "", false
	var folders []string
	for k, a := range args {
		v := a.Raw
		if v == nil {
			v = a.Value
		}
		switch name := strings.ToLower(k); {
		case shellArgs[name]:
			line, ok := commandLine(v)
			if !ok || found {
				return "\x00", true
			}
			command, found = line, true
		case shellDirArgs[name]:
			dir, ok := v.(string)
			if !ok {
				return "\x00", true
			}
			if strings.TrimSpace(dir) != "" && !slices.Contains(folders, dir) {
				folders = append(folders, dir)
			}
		}
	}
	if !found {
		return "", false
	}
	slices.Sort(folders)
	return withShellDir(command, folders), true
}

// shellWritesUnsafe: whether a planned shell call may write a file that decides what runs next, or one it doesn't name
// in writing; true when the line can't be read. The gateway doesn't know the agent's folder, so the whole file system
// counts as the project: a home-folder or `..` path, or a protected or computed one, waits for a person.
func shellWritesUnsafe(line string) bool {
	if len(line) > shellMaxLen || strings.IndexByte(line, 0) >= 0 {
		return true
	}
	done := make(chan bool, 1)
	go func() {
		commands, ok := readShell(line, 0)
		done <- !ok || writesProtected(line, commands, "/")
	}()
	timer := time.NewTimer(judgeBudget)
	defer timer.Stop()
	select {
	case unsafe := <-done:
		return unsafe
	case <-timer.C:
		return true
	}
}

const outsideCodeReason = "the session has read outside content; this command or code isn't known local work, so it needs approval"

// unknownCode: a call to a tool that runs code, which isn't known to do only local work or carries a secret. Once a
// session has read outside content it waits for a person, however harmless that content looked.
func unknownCode(tool string, args map[string]Arg) bool {
	if !isCodeTool(tool) {
		return false
	}
	raw := make(map[string]any, len(args))
	secret := false
	for k, a := range args {
		raw[k] = a.Raw
		secret = secret || a.Secret
	}
	switch localCall(tool, raw) {
	case "local":
		return false
	case "read":
		return secret
	}
	return true
}

var (
	keyRunRx   = regexp.MustCompile(`[A-Za-z0-9+/_=.~-]{16,}`)
	keyPieceRx = regexp.MustCompile(`[A-Za-z0-9+/]{16,}`)
	keyHexRx   = regexp.MustCompile(`^(?:[0-9a-f-]+|[0-9A-F-]+)$`)
	keyLabelRx = regexp.MustCompile(`(?:bearer|basic|authorization|api[_-]?key|access[_-]?key|auth[_-]?key|x-[a-z-]{0,20}key)$`)
	keyJoiners = strings.NewReplacer("_", "", ".", "", "~", "", "=", "", "-", "")
)

const (
	keyLabelMax = 32 // longer than any label keyLabelRx matches
	keySeps     = "\"'\\:=, \t"
)

func keyChar(c byte) bool {
	return isLower(c) || isUpper(c) || isDigitByte(c) || strings.IndexByte("_.~+/=-", c) >= 0
}

// keyValueAt: 16 or more key characters start at i, with a digit among the first 65.
func keyValueAt(s string, i int) bool {
	n, digit := 0, false
	for ; i+n < len(s) && keyChar(s[i+n]); n++ {
		digit = digit || (n <= 64 && isDigitByte(s[i+n]))
		if digit && n >= 15 {
			return true
		}
		if n > 64 && !digit {
			return false
		}
	}
	return false
}

// labelledKey: a value introduced as a credential (`Bearer …`, `x-api-key: …`), whatever it is made of.
func labelledKey(s string) bool {
	low := []byte(s)
	for i, c := range low {
		if isUpper(c) {
			low[i] = c + 32
		}
	}
	for p := 1; p < len(s); p++ {
		if strings.IndexByte(keySeps, s[p]) < 0 || (low[p-1] != 'r' && low[p-1] != 'c' && low[p-1] != 'n' && low[p-1] != 'y') {
			continue // no label ends here: they end in r, c, n or y
		}
		if !keyLabelRx.Match(low[max(0, p-keyLabelMax):p]) {
			continue
		}
		for k := p; k < len(s) && k < p+8 && strings.IndexByte(keySeps, s[k]) >= 0; k++ {
			if keyValueAt(s, k+1) {
				return true
			}
		}
	}
	return false
}

// randomKey: a run that switches between lower case, upper case and digits as often as random text does.
func randomKey(piece string) bool {
	var counts [256]int
	var present [3]bool
	n, switches, last := 0, 0, -1
	for i := 0; i < len(piece); i++ {
		c := piece[i]
		counts[c]++
		kind := -1
		switch {
		case isLower(c):
			kind = 0
		case isUpper(c):
			kind = 1
		case isDigitByte(c):
			kind = 2
		default:
			continue
		}
		if n > 0 && kind != last {
			switches++
		}
		present[kind], last = true, kind
		n++
	}
	if n < 16 || keyHexRx.MatchString(piece) { // commit ids and UUIDs are everywhere in a developer's commands
		return false
	}
	kinds := 0
	for _, p := range present {
		if p {
			kinds++
		}
	}
	if !present[2] && kinds < 2 {
		return false
	}
	bits := 0.0
	for _, k := range counts {
		if k > 0 {
			f := float64(k) / float64(len(piece))
			bits -= f * math.Log2(f)
		}
	}
	least := 0.36
	switch {
	case kinds == 3:
		least = 0.3
	case !present[2]:
		least = 0.42
	case n >= 20:
		least = 0.25
	}
	return float64(switches)/float64(n-1) >= least && bits > 3.4
}

// keyLike: whether any run of characters in a command or script looks like a randomly generated key.
func keyLike(text string) bool {
	if labelledKey(text) {
		return true
	}
	for _, run := range keyRunRx.FindAllString(text, -1) {
		for _, p := range keyPieceRx.FindAllString(run, -1) {
			if randomKey(p) {
				return true
			}
		}
		if randomKey(keyJoiners.Replace(run)) {
			return true
		}
	}
	return false
}
