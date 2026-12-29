// Shell commands that only do ordinary local development work. Once a session has read outside content, a command waits
// for a person unless every command in its line is on this list. Mirrors xtrom_sdk/local/known_local.py and
// xtrom-sdk-ts/src/local/known-local.ts; shared cases in xtrom-engine/known_local_cases.json.
package main

import (
	"regexp"
	"strings"
)

const shellMaxLen = 64 << 10 // a longer command line isn't read: it waits for a person

var (
	shAssignRx    = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\+?=[^\x00]*$`)
	shNameRx      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	shHarmlessVar = wordSet("NODE_ENV PYTHONPATH PYTHONUNBUFFERED PYTHONDONTWRITEBYTECODE PYTHONHASHSEED PYTHONIOENCODING " +
		"PYTHONUTF8 PYTHONWARNINGS")
	// Variables that change which program runs, or what it loads.
	shRiskyVarRx = regexp.MustCompile(`^(?:PATH|IFS|NF|ENV|BASH_ENV|SHELL|SHELLOPTS|BASHOPTS|PROMPT_COMMAND|PS[0-4]|CDPATH|FPATH|ZDOTDIR|PAGER` +
		`|EDITOR|VISUAL|BROWSER|MAKEFLAGS|MAKEFILES|GNUMAKEFLAGS|LESSOPEN|LESSCLOSE|RUSTC|RUSTDOC|CC|CXX|HOME|[A-Z]+_PROXY` +
		`|[a-z]+_proxy|RUSTFLAGS|GOROOT|(?:LD|DYLD|GIT|GH|NODE|NPM|npm|CARGO|GO|PERL|RUBY|JAVA|RIPGREP|RUSTC|JQ)_.*` +
		`|GOFLAGS|PYTHON.*)$`)
	shReserved   = wordSet("{ } ! if then elif else do while until")
	shEnds       = wordSet("done fi } )")
	shBinRx      = regexp.MustCompile(`^(?:/usr/local|/opt/homebrew|/usr)?/bin/([A-Za-z0-9_.+-]+)$`)
	shVenvRx     = regexp.MustCompile("^(?:[^ \\t\\r\\n$`]*/)?\\.?venv/bin/(python[0-9.]*|pytest|ruff|mypy|black)$")
	shActivateRx = regexp.MustCompile("^(?:[^ \\t\\r\\n$`]*/)?\\.?venv/bin/activate$")

	// Programs that can't run another program, reach the network or remove files, whatever their arguments.
	shPlain = wordSet("ls pwd echo cat head tail wc grep egrep fgrep uniq cut tr diff tree which file stat du df date true false cd " +
		"mkdir touch cp mv ln jq basename dirname realpath readlink sleep test [ [[ : exit return break continue " +
		"shift wait seq tac rev nl column paste comm join fold expand tee md5 md5sum shasum sha256sum cksum base64 xxd " +
		"hexdump od strings cmp uname whoami id ps pgrep sw_vers mktemp rmdir pushd popd type tsc eslint ruff mypy " +
		"black pytest jest vitest gofmt shellcheck actionlint gitleaks unset rg sort find prettier")
	shXargs = wordSet("grep egrep fgrep cat wc ls head tail stat file basename dirname echo du")
	shNamed = wordSet("export local declare typeset readonly read")
	shGit   = wordSet("status diff log show add commit branch checkout switch restore stash rev-parse merge rebase blame ls-files mv " +
		"rm init tag grep cat-file ls-tree merge-base describe shortlog rev-list for-each-ref name-rev reflog " +
		"cherry-pick submodule apply check-ignore symbolic-ref count-objects diff-tree show-ref fetch pull ls-remote " +
		"config remote worktree")
	shGitRemoteOpts = wordSet("-q --quiet --all --prune -p --tags --no-tags --rebase --no-rebase --ff-only --unshallow " +
		"--autostash --heads --refs --exit-code --symref -v --verbose")
	shRunners = map[string]map[string]bool{
		"npm": wordSet("test t run lint build"), "pnpm": wordSet("test t run lint build"), "yarn": wordSet("test run lint build"),
		"bun": wordSet("test run"), "cargo": wordSet("test build check fmt clippy"), "go": wordSet("test build vet fmt"),
	}
	// Options that make one of these programs run something else, matched by prefix (long options can be shortened).
	shRunsOther = map[string][]string{
		"rg":       {"--pre", "--hostname-bin"},
		"sort":     {"--co", "--files0"},
		"find":     {"-exec", "-execdir", "-delete", "-ok", "-okdir"},
		"make":     {"--ev", "--fi", "--mak", "-f", "-E", "-I", "--inc"},
		"npm":      {"--sc", "--node", "--us", "--gl"},
		"pnpm":     {"--sc", "--node", "--us", "--gl"},
		"yarn":     {"--sc", "--use"},
		"bun":      {"--shell", "--preload", "-r"},
		"cargo":    {"--config"},
		"go":       {"-exec", "--exec", "-toolexec", "--toolexec", "-vettool", "--vettool"},
		"prettier": {"--plugin", "--config"},
	}
	shPyModules = wordSet("pytest unittest mypy ruff black json.tool py_compile compileall")
	shGh        = map[string]map[string]bool{
		"pr": wordSet("view list checks status diff"), "issue": wordSet("view list status"), "run": wordSet("view list watch"),
		"release": wordSet("view list"), "repo": wordSet("view list"), "workflow": wordSet("view list"), "label": wordSet("list"),
	}
	shGhAPIFlags  = wordSet("--paginate --slurp -i --include --silent --allow-escape-sequences")
	shGhAPIValued = wordSet("-q --jq -t --template --cache")

	shOptionInVarRx = regexp.MustCompile(`(?:^|[ \t\n;&|(])[A-Za-z_][A-Za-z0-9_]*=["']?-`)
	shSplitOptionRx = regexp.MustCompile(`(?:^|[ \t\n;&|(])[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*|'[^']*)[ \t\n]-`)
	shTakesVarRx    = regexp.MustCompile(`\b(?:rg|sort|find|make|npm|pnpm|yarn|bun|cargo|go|git|prettier|sed|awk|gh|xargs)\b[^;|&\n]*[ \t]\$`)
	shTargetRx      = regexp.MustCompile(`[<>]&?[ \t]*([^ \t\r\n;|&()<>]+)`)
	shOneVarRx      = regexp.MustCompile("^\\$(?:\\{[A-Za-z0-9_]+\\}|[A-Za-z0-9_]+)(?:/[^$`]*)?$")
	shSocketRx      = regexp.MustCompile(`/dev/(?:tcp|udp)|/dev/[^ \t\r\n;|&()]*[$*?\[{]`)
	shTcpDirRx      = regexp.MustCompile(`/(?:tcp|udp)/`)
	shTcpWordRx     = regexp.MustCompile(`\b(?:tcp|udp)\b`)
	shUnquote       = strings.NewReplacer(`"`, "", "'", "", `\`, "")
	shArrayRunRx    = regexp.MustCompile("[A-Za-z0-9_]\\[[^\\]\\n]*(?:\\$\\(|`)")
	shUnseenRx      = regexp.MustCompile(`<<(?:[^\n]*<|[^\n]*\\\r?$)`)
	shSetsPRx       = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])[pdqQ](?:=|[ \t]+in\b|[ \t]*(?:$|[;<\n]))`)
	shUsesPRx       = regexp.MustCompile(`\$[pdqQ]`)

	shSedFlagRx    = regexp.MustCompile(`^(?:-[nErsuz]+|--quiet|--silent|--regexp-extended|--posix|-[nEr]*i(?:\.[A-Za-z0-9]+)?|--in-place)$`)
	shAwkOptRx     = regexp.MustCompile(`^-[Fv][^\n]`)
	shAwkRunsRx    = regexp.MustCompile(`\||@|system|getline|inet`)
	shDepthRx      = regexp.MustCompile(`^--depth=[0-9]+$`)
	shRemoteRx     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	shRefRx        = regexp.MustCompile(`^\+?[A-Za-z0-9][A-Za-z0-9_./*:-]*$`)
	shGitConfRx    = regexp.MustCompile(`^(?:user\.(?:name|email)|color\.[a-z]+)=[^\x00]*$`)
	shGitGrepRx    = regexp.MustCompile(`^(?:-[A-Za-z]*O|--op)`)
	shGhRepoOptRx  = regexp.MustCompile(`^(?:-R|--repo=)([^\x00]+)$`)
	shGhRepoRx     = regexp.MustCompile(`^=?(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|\$[A-Za-z0-9_]+|\$\{[A-Za-z0-9_]+\})$`)
	shGhAPIValRx   = regexp.MustCompile(`^--(?:jq|template|cache)=`)
	shGhAPIPathRx  = regexp.MustCompile("^(?:/?[A-Za-z0-9{][^:$`]*|repos/[^:`(]*)$")
	shPyFlagsRx    = regexp.MustCompile(`^-[IuBsEq]+$`)
	shPyCodeRx     = regexp.MustCompile(`^-[IuBsEq]*c$`)
	shPythonRx     = regexp.MustCompile(`^python[0-9.]*$`)
	shSetOptRx     = regexp.MustCompile(`^(?:[-+][A-Za-z]+|pipefail|errexit|nounset|xtrace)$`)
	shTimeRx       = regexp.MustCompile(`^[0-9.]+[smhd]?$`)
	shXargsOptRx   = regexp.MustCompile(`^(?:-0|-r|-[nPL][0-9]*)$`)
	shXargsAloneRx = regexp.MustCompile(`^-[nPL]$`)
	shMakeArgRx    = regexp.MustCompile(`^[A-Za-z0-9_.=/-]*$`)
	shMakeOptRx    = regexp.MustCompile(`^-[A-Za-z]*[fIE]`)
)

func startsAny(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func anyArg(args []string, bad func(string) bool) bool {
	for _, a := range args {
		if bad(a) {
			return true
		}
	}
	return false
}

func argAt(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}

func from(args []string, i int) []string {
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

func shWordByte(c byte) bool { return isLower(c) || isUpper(c) || isDigitByte(c) || c == '_' }

func riskyVar(name string) bool { return !shHarmlessVar[name] && shRiskyVarRx.MatchString(name) }

// joinedInVar: a variable set from text joined to another variable (`X=t$Y`), which could spell /dev/tcp.
func joinedInVar(text string) bool {
	end, stop := 0, 0 // where this word ends, and where a `${…` in it does: each is looked for once
	for i := 1; i < len(text); i++ {
		if text[i] != '=' {
			continue
		}
		named := false
		for k := i - 1; k >= 0 && shWordByte(text[k]) && !named; k-- {
			named = !isDigitByte(text[k])
		}
		if !named {
			continue
		}
		for end = max(end, i+1); end < len(text) && strings.IndexByte(" \t\r\n;|&", text[end]) < 0; end++ {
		}
		if at := strings.LastIndex(text[i+1:end], "$("); at >= 0 {
			i += at + 1 // only an assignment after it can count
			continue
		}
		for k := i + 1; k < end && k+1 < len(text); k++ {
			if text[k] != '$' {
				if shWordByte(text[k]) && text[k] != '_' && text[k+1] == '$' {
					return true
				}
				continue
			}
			if text[k+1] != '{' {
				continue
			}
			for stop = max(stop, k+2); stop < len(text) && strings.IndexByte("} \t\r\n", text[stop]) < 0; stop++ {
			}
			if stop+1 < len(text) && text[stop] == '}' && (text[stop+1] == '$' || (shWordByte(text[stop+1]) && text[stop+1] != '_')) {
				return true
			}
		}
		i = end // the rest of this word has been read
	}
	return false
}

// hiddenSocket: whether a redirect could open bash's /dev/tcp or /dev/udp, spelled out or put together from pieces.
func hiddenSocket(command string) bool {
	if !strings.ContainsAny(command, "<>") {
		return false
	}
	text := shUnquote.Replace(command)
	if shSocketRx.MatchString(text) {
		return true
	}
	variable := false
	for _, m := range shTargetRx.FindAllStringSubmatch(text, -1) {
		if shTcpDirRx.MatchString(m[1]) {
			return true
		}
		if strings.Contains(m[1], "$") {
			if !shOneVarRx.MatchString(m[1]) {
				return true
			}
			variable = true
		}
	}
	return variable && (shTcpWordRx.MatchString(text) || joinedInVar(text))
}

// sedPart: the index after the next unescaped stop, or -1. A `[…]` that holds stop isn't read, so it is refused.
func sedPart(script string, i int, stop byte) int {
	for i < len(script) {
		switch {
		case script[i] == '\\':
			i += 2
		case script[i] == '[':
			j := i + 1
			if j < len(script) && script[j] == '^' {
				j++
			}
			if j < len(script) && script[j] == ']' {
				j++
			}
			for j < len(script) && script[j] != ']' {
				k := -1
				if script[j] == '[' && j+1 < len(script) && strings.IndexByte(":.=", script[j+1]) >= 0 {
					if at := strings.Index(script[j+2:], string(script[j+1])+"]"); at >= 0 {
						k = j + 2 + at
					}
				}
				if k >= 0 {
					j = k + 2
				} else {
					j++
				}
			}
			if strings.IndexByte(script[i+1:min(j, len(script))], stop) >= 0 {
				return -1
			}
			i = j + 1
		case script[i] == stop:
			return i + 1
		default:
			i++
		}
	}
	return -1
}

// sedScript: whether a sed script only prints, deletes and substitutes (no `e`, which runs a command, no file access).
func sedScript(s string) bool {
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		switch {
		case strings.IndexByte(" \t\n;{}!,$+~0123456789pdqQDNPnhHgGxl=", c) >= 0:
			i++
		case c == '/' || c == '\\':
			stop := c
			if c == '\\' {
				if i++; i >= n {
					return false
				}
				stop = s[i]
			}
			if i = sedPart(s, i+1, stop); i < 0 {
				return false
			}
			for i < n && (s[i] == 'I' || s[i] == 'M') {
				i++
			}
		case c == 's' || c == 'y':
			if i+1 >= n || s[i+1] == '\\' || s[i+1] == '\n' {
				return false
			}
			stop := s[i+1]
			if i = sedPart(s, i+2, stop); i < 0 {
				return false
			}
			if i = sedPart(s, i, stop); i < 0 {
				return false
			}
			for i < n && strings.IndexByte("gpiIm0123456789", s[i]) >= 0 {
				i++
			}
			if i < n && strings.IndexByte(" \t\n;}", s[i]) < 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// sedNamesVar: `$name` in a script is a variable whose text isn't known here (`$` and `$p` are the last line).
func sedNamesVar(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		c := s[i+1]
		if strings.IndexByte("pdqQ=", c) >= 0 && (i+2 >= len(s) || !shWordByte(s[i+2])) {
			// The address is dropped, so what is left of it could meet what follows: `$` + `$pX` stays a variable.
			if i > 0 && s[i-1] == '$' {
				return true
			}
			i++
			continue
		}
		if isLower(c) || isUpper(c) || c == '_' || c == '{' || c == '(' {
			return true
		}
	}
	return false
}

func sedOk(args []string) bool {
	var scripts []string
	files := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-e" || a == "--expression":
			i++
			if i >= len(args) {
				return false
			}
			scripts = append(scripts, args[i])
		case strings.HasPrefix(a, "--expression="):
			scripts = append(scripts, a[len("--expression="):])
		case shSedFlagRx.MatchString(a):
		case strings.HasPrefix(a, "-"):
			return false
		case a != "":
			if files++; files == 1 && len(scripts) == 0 {
				scripts = append(scripts, a)
			}
		}
	}
	return len(scripts) > 0 && !anyArg(scripts, func(s string) bool { return !sedScript(s) || sedNamesVar(s) })
}

func awkOk(args []string) bool {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if args[i] == "-F" || args[i] == "-v" {
			i += 2
		} else if shAwkOptRx.MatchString(args[i]) {
			i++
		} else {
			return false
		}
	}
	if i >= len(args) {
		return false
	}
	p := strings.ReplaceAll(args[i], "||", "")
	if shAwkRunsRx.MatchString(p) {
		return false
	}
	for k := 0; k < len(p); k++ { // `$name` runs nothing in awk, but in double quotes it is the shell's
		if p[k] != '$' {
			continue
		}
		rest := p[k+1:]
		if strings.HasPrefix(rest, "NF") && (len(rest) == 2 || !shWordByte(rest[2])) {
			continue
		}
		rest = strings.TrimPrefix(rest, "{")
		if rest != "" && shWordByte(rest[0]) && !isDigitByte(rest[0]) {
			return false
		}
	}
	return true
}

// gitRemoteOk: a fetch from a remote this repository already has, with no address and no helper program.
func gitRemoteOk(args []string) bool {
	names := 0
	return !anyArg(args, func(a string) bool {
		if strings.HasPrefix(a, "-") {
			return !shGitRemoteOpts[a] && !shDepthRx.MatchString(a)
		}
		if names++; names == 1 {
			return !shRemoteRx.MatchString(a)
		}
		return !shRefRx.MatchString(a)
	})
}

func gitOk(args []string) bool {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		switch a := args[i]; {
		case a == "-C":
			i += 2
		case a == "--no-pager" || a == "-P" || a == "--version":
			i++
		case a == "-c" && shGitConfRx.MatchString(argAt(args, i+1)):
			i += 2
		default:
			return false
		}
	}
	if i >= len(args) {
		return anyArg(args, func(a string) bool { return a == "--version" })
	}
	sub, rest := args[i], args[i+1:]
	first := argAt(rest, 0)
	if !shGit[sub] {
		return false
	}
	switch sub {
	case "fetch", "pull", "ls-remote":
		return gitRemoteOk(rest)
	case "config":
		return first == "--get" || first == "--get-all" || first == "--get-regexp" || first == "--list" || first == "-l"
	case "remote":
		return len(rest) == 0 || (len(rest) == 1 && (first == "-v" || first == "show")) || first == "get-url"
	case "submodule":
		return len(rest) == 0 || first == "status" || first == "summary"
	case "worktree":
		return first == "list" || first == "add"
	case "init":
		return !anyArg(rest, func(a string) bool { return strings.HasPrefix(a, "--te") })
	case "rebase":
		return !anyArg(rest, func(a string) bool { return startsAny(a, "-x", "--ex") })
	case "grep":
		return !anyArg(rest, shGitGrepRx.MatchString)
	}
	return true
}

// ghOk: `gh` commands that only read from GitHub.
func ghOk(args []string) bool {
	for i, a := range args {
		if strings.HasPrefix(a, "--hostname") || (strings.Contains(a, "://") && !strings.HasPrefix(a, "https://github.com/")) {
			return false
		}
		// `-R host/owner/name` names another server
		name, repo := "", shGhRepoOptRx.FindStringSubmatch(a)
		switch {
		case repo != nil:
			name = repo[1]
		case a == "-R" || a == "--repo":
			name = argAt(args, i+1)
		default:
			continue
		}
		if !shGhRepoRx.MatchString(name) {
			return false
		}
	}
	if argAt(args, 0) == "api" {
		var paths []string
		for i := 1; i < len(args); i++ {
			a := args[i]
			switch {
			case shGhAPIValued[a] || ((a == "-X" || a == "--method") && argAt(args, i+1) == "GET"):
				i++
			case shGhAPIFlags[a] || shGhAPIValRx.MatchString(a):
			case strings.HasPrefix(a, "-"):
				return false
			default:
				paths = append(paths, a)
			}
		}
		return len(paths) == 1 && shGhAPIPathRx.MatchString(paths[0]) && paths[0] != "graphql"
	}
	return len(args) >= 2 && shGh[args[0]][args[1]]
}

func pythonOk(args, texts []string, verbatim bool) bool {
	i := 0
	for i < len(args) && shPyFlagsRx.MatchString(args[i]) {
		i++
	}
	if len(args) > i+1 && shPyCodeRx.MatchString(args[i]) {
		return onlyEditsFiles(args[i+1], false)
	}
	// The script is the heredoc; piped in, it can't be seen.
	if i >= len(args) || args[i] == "-" {
		return len(texts) == 1 && onlyEditsFiles(texts[0], verbatim)
	}
	if len(args) == i+1 && (args[i] == "--version" || args[i] == "-V") {
		return true
	}
	return args[i] == "-m" && shPyModules[argAt(args, i+1)]
}

// shellNamesOk: whether every variable these words set or read into is one that can't change what runs.
func shellNamesOk(words []string) bool {
	return !anyArg(words, func(w string) bool {
		if strings.HasPrefix(w, "-") {
			return false
		}
		name := w
		if m := shAssignRx.FindStringSubmatch(w); m != nil {
			name = m[1]
		}
		return !shNameRx.MatchString(name) || riskyVar(name)
	})
}

func localIf(ok bool) string {
	if ok {
		return "local"
	}
	return ""
}

// judgeShellCmd: "local", "read" (only reads, but from GitHub), or "" when the command isn't recognised.
func judgeShellCmd(all, texts []string, verbatim bool) string {
	i := 0
	for ; i < len(all); i++ {
		if m := shAssignRx.FindStringSubmatch(all[i]); m != nil {
			if riskyVar(m[1]) {
				return ""
			}
		} else if !shReserved[all[i]] {
			break
		}
	}
	words := all[i:]
	if len(words) == 0 || (shEnds[words[0]] && len(words) == 1) {
		return "local"
	}
	args := words[1:]
	switch words[0] {
	case "for": // an option in the list would reach a command as `$x`
		return localIf(len(args) > 0 && shellNamesOk(args[:1]) &&
			!anyArg(args, func(a string) bool { return strings.HasPrefix(a, "-") }))
	case "set": // `set -e -o pipefail`, not `set -- --pre=…`, which `$1` would pass on
		return localIf(!anyArg(args, func(a string) bool { return !shSetOptRx.MatchString(a) }))
	}
	head := words[0]
	if m := shBinRx.FindStringSubmatch(head); m != nil {
		head = m[1]
	} else if m := shVenvRx.FindStringSubmatch(head); m != nil {
		head = m[1]
	}
	switch head {
	case "time", "nohup":
		if len(args) > 0 && strings.HasPrefix(args[0], "-") {
			return ""
		}
		return judgeShellCmd(args, texts, verbatim)
	case "timeout":
		if len(args) == 0 || !shTimeRx.MatchString(args[0]) {
			return ""
		}
		return judgeShellCmd(args[1:], texts, verbatim)
	case "command":
		return localIf(argAt(args, 0) == "-v" || argAt(args, 0) == "-V")
	case "xargs":
		for len(args) > 0 && shXargsOptRx.MatchString(args[0]) {
			if shXargsAloneRx.MatchString(args[0]) {
				args = from(args, 2)
			} else {
				args = args[1:]
			}
		}
		return localIf(len(args) > 0 && shXargs[args[0]])
	}
	if other := shRunsOther[head]; anyArg(args, func(a string) bool { return startsAny(a, other...) }) {
		return ""
	}
	if head == "gh" {
		if ghOk(args) {
			return "read"
		}
		return ""
	}
	first := argAt(args, 0)
	switch {
	case shPlain[head]:
		return "local"
	case head == "make":
		var sets []string
		for _, a := range args {
			if strings.Contains(a, "=") {
				sets = append(sets, a)
			}
		}
		return localIf(shellNamesOk(sets) &&
			!anyArg(args, func(a string) bool { return !shMakeArgRx.MatchString(a) || shMakeOptRx.MatchString(a) }))
	case shRunners[head] != nil:
		return localIf(shRunners[head][first])
	case head == "printf":
		return localIf(first != "-v" || shellNamesOk(args[1:min(2, len(args))]))
	case shNamed[head]:
		return localIf(shellNamesOk(args))
	case head == "source" || head == ".":
		return localIf(len(args) == 1 && shActivateRx.MatchString(first))
	case head == "git":
		return localIf(gitOk(args))
	case head == "sed":
		return localIf(sedOk(args))
	case head == "awk":
		return localIf(awkOk(args))
	case shPythonRx.MatchString(head):
		return localIf(pythonOk(args, texts, verbatim))
	case head == "node":
		return localIf(first == "--test" || first == "--check" || first == "--version")
	}
	return ""
}

// heredocsVerbatim: every heredoc has a quoted end word, so its text reaches the command unchanged.
func heredocsVerbatim(command string) bool {
	for i := 0; i+1 < len(command); i++ {
		if command[i] != '<' || command[i+1] != '<' {
			continue
		}
		rest := strings.TrimLeft(strings.TrimPrefix(command[i+2:], "-"), " \t")
		if rest == "" || strings.IndexByte(`'"\`, rest[0]) < 0 {
			return false
		}
	}
	return true
}

// judgeLocal: "local" when every command is ordinary local work, "read" when some only read from GitHub, else "".
func judgeLocal(command string) string {
	if len(command) > shellMaxLen || hiddenSocket(command) {
		return ""
	}
	// An array index is run when bash evaluates it (`[[ 'a[$(cmd)]' -eq 0 ]]`), even from inside quotes.
	if shArrayRunRx.MatchString(command) {
		return ""
	}
	// An option kept in a variable (`X=--pre=…; rg $X`, or `X="a --pre=…"`, which the shell splits) can't be judged.
	if shOptionInVarRx.MatchString(command) || (shSplitOptionRx.MatchString(command) && shTakesVarRx.MatchString(command)) {
		return ""
	}
	commands, ok := readShell(command, 0)
	if !ok || len(commands) == 0 {
		return ""
	}
	coded := func(w string) bool { return strings.IndexByte(w, 0) >= 0 }
	for _, c := range commands {
		if anyArg(c.words, coded) || anyArg(c.stdin, coded) {
			return ""
		}
	}
	// A heredoc whose line also has another input (`< file`) can't be judged by its text: the command may read that one.
	verbatim, unseen := heredocsVerbatim(command), anyArg(strings.Split(command, "\n"), shUnseenRx.MatchString)
	// `sed "$p"` prints the last line, unless the command also sets a variable called p.
	if strings.Contains(command, "sed") && shSetsPRx.MatchString(command) && shUsesPRx.MatchString(command) {
		return ""
	}
	found := "local"
	for _, c := range commands {
		texts := c.stdin
		if unseen {
			texts = nil
		}
		switch judgeShellCmd(c.words, texts, verbatim) {
		case "":
			return ""
		case "read":
			found = "read"
		}
	}
	return found
}
