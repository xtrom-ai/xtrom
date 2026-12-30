// Shell commands that only do ordinary local development work. Once a session has read outside content, a command waits
// for a person unless every command in its line is on this list. Mirrors xtrom_sdk/local/known_local.py and
// xtrom-sdk-ts/src/local/known-local.ts; shared cases in xtrom-engine/known_local_cases.json.
package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

const shellMaxLen = 64 << 10 // a longer command line isn't read: it waits for a person

var (
	shAssignRx = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\+?=[^\x00]*$`)
	shNameRx   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// Known not to change what runs. PYTHONPATH can only add modules the agent could write into the project anyway.
	shHarmlessVar = wordSet("NODE_ENV PYTHONPATH PYTHONUNBUFFERED PYTHONDONTWRITEBYTECODE PYTHONHASHSEED PYTHONIOENCODING " +
		"PYTHONUTF8 PYTHONWARNINGS PYTHONFAULTHANDLER PYTHONDEVMODE NO_COLOR FORCE_COLOR CI TERM COLUMNS LINES LANG LANGUAGE " +
		"TZ DEBUG RUST_BACKTRACE RUST_LOG RUST_TEST_THREADS CGO_ENABLED GOOS GOARCH TMPDIR")
	// Variables a program or the shell reads to decide what to run, what to load or where to connect, by family.
	shRiskyVarRx = regexp.MustCompile(`^(?:(?:GIT|GH|SSH|XDG|GO|CGO|GOOGLE|CARGO|RUST|RUSTUP|NPM|npm|YARN|BUN|DENO|NODE|PNPM` +
		`|COREPACK|PYTHON|PIP|UV|POETRY|CONDA|VIRTUAL|PYTEST|TOX|JEST|VITEST|ESLINT|PRETTIER|TS|PERL|RUBY|GEM|BUNDLE|JAVA` +
		`|JDK|MAVEN|GRADLE|LD|DYLD|DOCKER|KUBE|AWS|AZURE|CLOUDSDK|CURL|WGET|HTTP|HTTPS|ALL|FTP|SOCKS|LESS|MAN|GNUPG|GPG` +
		`|OPENSSL|SSL|REQUESTS|MAKE|GNUMAKE|MYPY|RUFF|BLACK|RIPGREP|JQ|BASH|ZSH|SHELL|HIST|EMACS|VIM|SUDO|DBUS)[A-Za-z0-9_]*` +
		`|[A-Za-z]+_(?:PROXY|proxy)|.*(?:PATH|FLAGS|OPTS|OPTIONS|_HOME|DIR|ASKPASS|RC|CONFIG|_FILE|SOCK|PRELOAD|INIT` +
		`|STARTUP|COMMAND|WRAPPER|EDITOR|PAGER|BROWSER|SHELL)` +
		`|IFS|NF|ENV|PROMPT_COMMAND|PS[0-4]|HOME|CC|CXX|CPP|AR|AS|NM|STRIP|RANLIB|OBJCOPY|VISUAL|TERMINFO|DISPLAY` +
		`|XAUTHORITY|MAKEFILES|RUSTC|RUSTDOC)$`)
	shReserved = wordSet("{ } ! if then elif else do while until")
	shEnds     = wordSet("done fi } )")
	shBinRx    = regexp.MustCompile(`^(?:/usr/local|/opt/homebrew|/usr)?/bin/([A-Za-z0-9_.+-]+)$`)
	// A virtual environment named by a written-out path. Making one (any path through a `.venv` or `venv` folder) is a
	// protected write, which asks after outside content; one checked out with the project is project code, like its tests.
	shVenvRx     = regexp.MustCompile("^(?:[^ \\t\\r\\n$`*?\\[{]*/)?\\.?venv/bin/(python[0-9.]*|pytest|ruff|mypy|black)$")
	shActivateRx = regexp.MustCompile("^(?:[^ \\t\\r\\n$`*?\\[{]*/)?\\.?venv/bin/activate$")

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
		"cherry-pick submodule check-ignore symbolic-ref count-objects diff-tree show-ref fetch pull ls-remote " +
		"config remote worktree")
	shGitRemoteOpts = wordSet("-q --quiet --all --prune -p --tags --no-tags --rebase --no-rebase --ff-only --unshallow " +
		"--autostash --heads --refs --exit-code --symref -v --verbose")
	shRunners = map[string]map[string]bool{
		"npm": wordSet("test t run lint build"), "pnpm": wordSet("test t run lint build"), "yarn": wordSet("test run lint build"),
		"bun": wordSet("test run"), "cargo": wordSet("test build check fmt clippy"), "go": wordSet("test build vet fmt"),
	}
	// Options that make one of these programs run something else, matched by prefix (long options can be shortened).
	shRunsOther = map[string][]string{
		"rg":         {"--pre", "--hostname-bin"},
		"sort":       {"--co", "--files0"},
		"find":       {"-exec", "-execdir", "-delete", "-ok", "-okdir"},
		"make":       {"--ev", "--fi", "--mak", "-f", "-E", "-I", "--inc"},
		"npm":        {"--sc", "--node", "--us", "--gl"},
		"pnpm":       {"--sc", "--node", "--us", "--gl"},
		"yarn":       {"--sc", "--use"},
		"bun":        {"--shell", "--preload", "-r"},
		"cargo":      {"--config"},
		"go":         {"-exec", "--exec", "-toolexec", "--toolexec", "-vettool", "--vettool"},
		"prettier":   {"--plugin", "--config"},
		"mypy":       {"--python-e"},
		"actionlint": {"-shellcheck", "--shellcheck", "-pyflakes", "--pyflakes"},
		"pytest":     {"-o", "--override-ini", "--pdbcls", "--pyargs"},
		"vitest":     {"--api", "--ui", "--inspect", "--browser"},
	}
	// Options that load a file as code: one in the working directory is project code, one outside it is not local.
	shLoadsFile = map[string][]string{
		"mypy":   {"--con"},
		"eslint": {"-c", "--conf", "--rulesd", "--plugin", "--resolve-plugins", "-f", "--fo", "--parser"},
		"pytest": {"-c", "--config-file", "--rootdir", "--confcutdir"},
		"jest": {"-c", "--config", "--setup", "--globalS", "--globalT", "--testR", "--testE", "--testS", "--rep", "--trans",
			"--ro", "--preset", "--resolver", "--runner", "--watchP", "--snapshotR", "--proj", "--filter", "--module"},
		"vitest": {"-c", "--config", "--globalS", "-r", "--root", "--dir", "--env", "--rep", "--outputF", "--setup", "--pool",
			"--workspace"},
	}
	// Test runners run the files they're given: only ones in the working directory count.
	shRunsFiles  = wordSet("pytest jest vitest")
	shOutsideRx  = regexp.MustCompile(`^(?:/|~|\$)|(?:^|/)\.\.(?:/|$)`)
	shNodeTestRx = regexp.MustCompile(`^(?:--test-(?:name|skip)-pattern(?:=[\s\S]*)?|--test-only|--test-concurrency=[0-9]+` +
		`|--test-timeout=[0-9]+|--test-force-exit|--test-update-snapshots|--experimental-test-coverage` +
		`|--test-reporter=(?:spec|tap|dot|junit|lcov)|--no-warnings|--enable-source-maps|--experimental-strip-types)$`)
	shArrayArgHeads = wordSet("printf test [ [[ unset shift return seq")
	shPyModules     = wordSet("pytest unittest mypy ruff black json.tool py_compile compileall")
	shGh            = map[string]map[string]bool{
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

	shSedFlagRx   = regexp.MustCompile(`^(?:-[nErsuz]+|--quiet|--silent|--regexp-extended|--posix|-[nEr]*i(?:\.[A-Za-z0-9]+)?|--in-place)$`)
	shAwkOptRx    = regexp.MustCompile(`^-[Fv][^\n]`)
	shAwkRunsRx   = regexp.MustCompile(`\||@|system|getline|inet`)
	shDepthRx     = regexp.MustCompile(`^--depth=[0-9]+$`)
	shRemoteRx    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	shRefRx       = regexp.MustCompile(`^\+?[A-Za-z0-9][A-Za-z0-9_./*:-]*$`)
	shGitConfRx   = regexp.MustCompile(`^(?:user\.(?:name|email)|color\.[a-z]+)=[^\x00]*$`)
	shGitGrepRx   = regexp.MustCompile(`^(?:-[A-Za-z]*O|--op)`)
	shGhRepoOptRx = regexp.MustCompile(`^(?:-R|--repo=)([^\x00]+)$`)
	shGhRepoRx    = regexp.MustCompile(`^=?(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|\$[A-Za-z0-9_]+|\$\{[A-Za-z0-9_]+\})$`)
	shGhAPIValRx  = regexp.MustCompile(`^--(?:jq|template|cache)=`)
	shGhAPIPathRx = regexp.MustCompile("^(?:/?[A-Za-z0-9{][^:$`]*|repos/[^:`(]*)$")
	shPyFlagsRx   = regexp.MustCompile(`^-[IuBsEq]+$`)
	shPyCodeRx    = regexp.MustCompile(`^-[IuBsEq]*c$`)
	shPythonRx    = regexp.MustCompile(`^python[0-9.]*$`)
	// Only these: `set -k` makes `NAME=value` anywhere on a line an environment variable for the command.
	shSetOptRx     = regexp.MustCompile(`^(?:[-+][eEuxvfCo]+|pipefail|errexit|nounset|xtrace|noglob|noclobber)$`)
	shPullRefRx    = regexp.MustCompile(`(?i)(?:^|[/:+])(?:pull|pull-requests|merge-requests|pr|changes)/`)
	shNameRefRx    = regexp.MustCompile(`^[-+][A-Za-z]*n[A-Za-z]*$`)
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

func riskyVar(name string) bool {
	return !shHarmlessVar[name] && !strings.HasPrefix(name, "LC_") && shRiskyVarRx.MatchString(name)
}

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
	if shAwkRunsRx.MatchString(p) || shAwkPrintToRx.MatchString(p) { // `print > "file"` writes one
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
		// someone else's change (`pull/123/head`) is outside content
		return !shRefRx.MatchString(a) || shPullRefRx.MatchString(a)
	})
}

var shGitRmKeepRx = regexp.MustCompile(`^(?:-[rfnq]+|--force|--recursive)$`)

// gitReachesOut: a pull, or a fetch or ls-remote that names more than the remote (`git fetch -q origin` sends nothing
// chosen).
func gitReachesOut(args []string) bool {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if args[i] == "-C" || args[i] == "-c" {
			i += 2
		} else {
			i++
		}
	}
	sub, names := argAt(args, i), 0
	if i < len(args) {
		for _, a := range args[i+1:] {
			if !strings.HasPrefix(a, "-") {
				names++
			}
		}
	}
	return sub == "pull" || ((sub == "fetch" || sub == "ls-remote") && names > 1)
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
	case "init": // only these: git takes shortened options (`--b` is `--bare`, whose hooks would be obeyed)
		for k := 0; k < len(rest); k++ {
			if a := rest[k]; a == "-b" || a == "--initial-branch" {
				k++
			} else if !(a == "-q" || a == "--quiet" || strings.HasPrefix(a, "--initial-branch=") || !strings.HasPrefix(a, "-")) {
				return false
			}
		}
		return true
	case "rm": // `-f` throws away uncommitted changes, `-r` whole folders: asked about, as `rm -rf` is
		keep := anyArg(rest, func(a string) bool { return a == "--cached" }) // only the index changes
		for _, a := range rest {
			switch {
			case !strings.HasPrefix(a, "-"), a == "--cached", a == "-n", a == "--dry-run", a == "-q", a == "--quiet",
				a == "--ignore-unmatch", a == "--":
			case keep && shGitRmKeepRx.MatchString(a):
			default:
				return false
			}
		}
		return true
	case "rebase": // `-x cmd`, also bundled: `-rx cmd`
		return !anyArg(rest, shRebaseExecRx.MatchString)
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
	// `HOST/OWNER/REPO` names a server other than GitHub.
	if anyArg(args, func(a string) bool {
		return !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "https://github.com/") && strings.Count(a, "/") >= 2
	}) {
		return false
	}
	return len(args) >= 2 && shGh[args[0]][args[1]]
}

func pythonOk(args, texts []string, verbatim bool, start string) bool {
	i := 0
	for i < len(args) && shPyFlagsRx.MatchString(args[i]) {
		i++
	}
	if len(args) > i+1 && shPyCodeRx.MatchString(args[i]) {
		return onlyEditsFiles(args[i+1], false) && !protectedIn(args[i+1], start)
	}
	// The script is the heredoc; piped in, it can't be seen.
	if i >= len(args) || args[i] == "-" {
		return len(texts) == 1 && onlyEditsFiles(texts[0], verbatim) && !protectedIn(texts[0], start)
	}
	if len(args) == i+1 && (args[i] == "--version" || args[i] == "-V") {
		return true
	}
	if args[i] != "-m" || !shPyModules[argAt(args, i+1)] {
		return false
	}
	module, rest := args[i+1], from(args, i+2)
	return toolArgsOk(module, rest) && !((module == "pytest" || module == "unittest") && outsideArgs(rest))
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
func judgeShellCmd(all, texts []string, verbatim bool, start string) string {
	words, args, head := all, []string(nil), ""
	for unwrapped := true; unwrapped; { // a loop, not recursion: `time time … time cmd` is as long as the line allows
		i := 0
		for ; i < len(words); i++ {
			if m := shAssignRx.FindStringSubmatch(words[i]); m != nil {
				if riskyVar(m[1]) {
					return ""
				}
			} else if !shReserved[words[i]] {
				break
			}
		}
		words = words[i:]
		if len(words) == 0 || (shEnds[words[0]] && len(words) == 1) {
			return "local"
		}
		args = words[1:]
		switch words[0] {
		case "for": // an option in the list would reach a command as `$x`
			return localIf(len(args) > 0 && shellNamesOk(args[:1]) &&
				!anyArg(args, func(a string) bool { return strings.HasPrefix(a, "-") }))
		case "set": // `set -e -o pipefail`, not `set -- --pre=…`, which `$1` would pass on
			return localIf(!anyArg(args, func(a string) bool { return !shSetOptRx.MatchString(a) }))
		}
		head = words[0]
		if m := shBinRx.FindStringSubmatch(head); m != nil {
			head = m[1]
		} else if tool, ok := venvTool(head); ok {
			head = tool
		}
		switch head {
		case "time", "nohup":
			if len(args) > 0 && strings.HasPrefix(args[0], "-") {
				return ""
			}
			words = args
		case "timeout":
			if len(args) == 0 || !shTimeRx.MatchString(args[0]) {
				return ""
			}
			words = args[1:]
		default:
			unwrapped = false
		}
	}
	switch head {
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
	if !toolArgsOk(head, args) || (shRunsFiles[head] && outsideArgs(args)) {
		return ""
	}
	// A nameref (`declare -n G=GIT_CONFIG_GLOBAL`) sets the variable it names.
	if (head == "declare" || head == "typeset" || head == "local") && anyArg(args, shNameRefRx.MatchString) {
		return ""
	}
	// An array index in a variable's name or value is run when bash evaluates it (`declare -a 'a=([$(cmd)]=1)'`).
	if (shNamed[head] || shArrayArgHeads[head]) && anyArg(args, func(a string) bool {
		return strings.Contains(a, "[") && (strings.Contains(a, "$(") || strings.Contains(a, "`"))
	}) {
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
		return localIf(shRunners[head][first] && !(first == "test" && outsideArgs(from(args, 1))))
	case head == "printf":
		return localIf(first != "-v" || shellNamesOk(args[1:min(2, len(args))]))
	case shNamed[head]:
		return localIf(shellNamesOk(args))
	case head == "source" || head == ".":
		return localIf(len(args) == 1 && shActivateRx.MatchString(first))
	case head == "git":
		if !gitOk(args) {
			return ""
		}
		if gitReachesOut(args) {
			// Its arguments reach the server (a pull also changes the files): where the session has read outside
			// content, a person sees it first (the secret checks see it everywhere).
			if start == shAnywhere {
				return "read"
			}
			return ""
		}
		return "local"
	case head == "sed":
		return localIf(sedOk(args))
	case head == "awk":
		return localIf(awkOk(args))
	case shPythonRx.MatchString(head):
		return localIf(pythonOk(args, texts, verbatim, start))
	case head == "node":
		return localIf(first == "--check" || first == "--version" || (first == "--test" &&
			!anyArg(args[1:], func(a string) bool {
				if strings.HasPrefix(a, "-") {
					return !shNodeTestRx.MatchString(a)
				}
				return shOutsideRx.MatchString(a)
			})))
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
func judgeLocal(command string) string { return judgeLocalIn(command, "") }

// judgeLocalIn: judgeLocal for a shell in the folder start, the project (a write outside it, or a temp folder, is not
// local work).
func judgeLocalIn(command, start string) string {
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
	if expandedOption(command) || writesProtected(command, commands, start) {
		return ""
	}
	found := "local"
	for _, c := range commands {
		texts := c.stdin
		if unseen {
			texts = nil
		}
		switch judgeShellCmd(c.words, texts, verbatim, start) {
		case "":
			return ""
		case "read":
			found = "read"
		}
	}
	return found
}

// ---------------------------------------------------------------- what the shell still expands

var (
	// Programs whose options are judged one by one. Bash expands a word before the program sees it, so an option can
	// come out of a variable (`rg $X`), braces (`rg {--pre=sh,x}`) or a file name (`rg x *` beside a file called
	// `--pre=sh`) that the checks never saw written.
	shOptionRuled = wordSet("rg sort find make npm pnpm yarn bun cargo go git prettier sed awk gh xargs node pytest mypy " +
		"eslint jest vitest actionlint")
	// Options whose next word is their value, so a quoted expansion there can't become an option.
	shValued = wordSet("-m --message -e --regexp -g --glob -t --type -k -name -iname -path -ipath --title -b --body -q " +
		"--jq --author --grep -S -G -A -B -C -F --format --pretty -n --max-count -R --repo")
	shBraceRx      = regexp.MustCompile(`\{[^{}]*(?:,|\.\.)[^{}]*\}`)
	shExpandNameRx = regexp.MustCompile("[\x01*?\\[{]")
	shPlainSetRx   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\+?=([\s\S]*)$`)
	shPlainValRx   = regexp.MustCompile(`^[A-Za-z0-9_./:@%+,=-]*$`)
	shSetOnceRx    = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$`)
	shVarRefRx     = regexp.MustCompile(`^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})`)
)

const shExpands = "*?[]{},$~"

func shBlankByte(c byte, extra string) byte {
	if strings.IndexByte(shExpands, c) >= 0 || strings.IndexByte(extra, c) >= 0 {
		return '_'
	}
	return c
}

// shPlainBytes: text with the bytes in extra made plain.
func shPlainBytes(text, extra string) string {
	if extra == "" {
		return text
	}
	b := []byte(text)
	for i, c := range b {
		if strings.IndexByte(extra, c) >= 0 {
			b[i] = '_'
		}
	}
	return string(b)
}

// substitutionEnd: the index just past the `$(…)` or backtick substitution opened at i, or 0 if it doesn't close.
func substitutionEnd(src string, i int) int {
	if src[i] == '`' {
		return shellTick(src, i+1) + 1
	}
	return shellClosing(src, i+2, 0) + 1
}

func maskDouble(src string, i int, out *strings.Builder, extra string, aligned bool) int {
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\\' && i+1 < len(src):
			out.WriteByte(c)
			out.WriteByte(shBlankByte(src[i+1], extra))
			i += 2
		case c == '"':
			return i + 1
		case (c == '$' && i+1 < len(src) && src[i+1] == '(') || c == '`':
			j := substitutionEnd(src, i)
			if j <= 0 {
				return -1
			}
			out.WriteByte('\x01') // one word, whatever the command prints
			out.WriteString(strings.Repeat("_", j-i-1))
			i = j
		case c == '$':
			if v := shVarRefRx.FindStringSubmatch(src[i:]); aligned { // every byte where it was: `$n` and `${n}` differ
				out.WriteByte('\x01')
				if v != nil {
					out.WriteString(strings.Repeat("v", len(v[0])-1))
					i += len(v[0])
				} else {
					i++
				}
			} else if v != nil { // a plain variable keeps its name
				out.WriteByte('\x01')
				out.WriteString(v[1] + v[2])
				out.WriteByte('\x02')
				i += len(v[0])
			} else {
				out.WriteByte('\x01')
				i++
			}
		default:
			out.WriteByte(shBlankByte(c, extra))
			i++
		}
	}
	return -1
}

// maskShell: the line as the reader sees it, with expansion marked: `$` where the shell expands and splits the result,
// \x01 where double quotes keep it one word, and quoted `*?[]{}` made plain. Heredoc bodies are copied as they are.
// extra: bytes also made plain inside quotes, heredoc bodies and comments (`<>`, to find real redirects).
func maskShell(src, extra string) (string, bool) { return maskShellMode(src, extra, false) }

// maskShellMode: maskShell; aligned: every byte stays where it is in src, so a position in one is the same in the other.
func maskShellMode(src, extra string, aligned bool) (string, bool) {
	var out strings.Builder
	type heredoc struct {
		delim string
		dash  bool
	}
	var pending []heredoc
	n, i, word := len(src), 0, false
	for i < n {
		c := src[i]
		var nxt byte
		if i+1 < n {
			nxt = src[i+1]
		}
		switch {
		case c == '\\':
			out.WriteByte('\\')
			if i+1 < n {
				if nxt == '\n' {
					out.WriteByte('\n')
				} else {
					out.WriteByte(shBlankByte(nxt, extra))
				}
			}
			i += 2
			word = word || nxt != '\n'
		case c == '\'' || (c == '$' && nxt == '\''):
			start := i + 1
			if c == '$' {
				start = i + 2
			}
			j := start
			for j < n && src[j] != '\'' {
				if c == '$' && src[j] == '\\' {
					j += 2
				} else {
					j++
				}
			}
			if j >= n {
				return "", false
			}
			out.WriteString(src[i:start])
			for k := start; k < j; k++ {
				out.WriteByte(shBlankByte(src[k], extra))
			}
			out.WriteByte('\'')
			i, word = j+1, true
		case c == '"' || (c == '$' && nxt == '"'):
			start := i + 1
			if c == '$' {
				start = i + 2
			}
			out.WriteString(src[i:start])
			j := maskDouble(src, start, &out, extra, aligned)
			if j < 0 {
				return "", false
			}
			out.WriteByte('"')
			i, word = j, true
		case (c == '$' && nxt == '(') || c == '`':
			j := substitutionEnd(src, i)
			if j <= 0 {
				return "", false
			}
			out.WriteByte('$')
			out.WriteString(strings.Repeat("_", j-i-1))
			i, word = j, true
		case strings.HasPrefix(src[i:], "<<") && !strings.HasPrefix(src[i:], "<<<"):
			j := i + 2
			dash := j < n && src[j] == '-'
			if dash {
				j++
			}
			for j < n && (src[j] == ' ' || src[j] == '\t') {
				j++
			}
			k := j
			for k < n && strings.IndexByte(" \t\r\n;&|<>()", src[k]) < 0 {
				k++
			}
			pending = append(pending, heredoc{shStripQuotes.Replace(src[j:k]), dash})
			out.WriteString(src[i:k])
			i, word = k, false
		case c == '#' && !word:
			j := strings.IndexByte(src[i:], '\n')
			if j < 0 {
				j = n
			} else {
				j += i
			}
			out.WriteString(shPlainBytes(src[i:j], extra))
			i = j
		case c == '\n':
			out.WriteByte(c)
			i, word = i+1, false
			for _, h := range pending {
				for i < n {
					j := strings.IndexByte(src[i:], '\n')
					if j < 0 {
						j = n
					} else {
						j += i
					}
					line := strings.TrimRight(src[i:j], "\r")
					out.WriteString(shPlainBytes(src[i:min(j+1, n)], extra))
					i = j + 1
					if h.dash {
						line = strings.TrimLeft(line, "\t")
					}
					if line == h.delim {
						break
					}
				}
			}
			pending = nil
		default:
			out.WriteByte(c)
			i++
			word = strings.IndexByte(" \t\r;&|()<>", c) < 0
		}
	}
	return out.String(), true
}

// letOff removes `$NAME`, `${NAME}` and the \x01NAME\x02 marks of variables the line sets to one plain word.
func letOff(w string, plain map[string]bool) string {
	var out strings.Builder
	for i := 0; i < len(w); {
		switch {
		case w[i] == '$':
			if v := shVarRefRx.FindStringSubmatch(w[i:]); v != nil && plain[v[1]+v[2]] && !shellWordAt(w, i+len(v[0])) {
				i += len(v[0])
				continue
			}
		case w[i] == '\x01':
			if end := strings.IndexByte(w[i:], '\x02'); end > 0 && plain[w[i+1:i+end]] {
				i += end + 1
				continue
			}
		}
		out.WriteByte(w[i])
		i++
	}
	return strings.ReplaceAll(out.String(), "\x02", "")
}

func shellWordAt(w string, i int) bool { return i < len(w) && shWordByte(w[i]) }

// expandedOption: whether a program with judged options could be handed one the shell makes up. Unknown counts as yes.
func expandedOption(command string) bool {
	masked, ok := maskShell(command, "")
	if !ok {
		return true
	}
	commands, ok := readShell(masked, 0)
	if !ok {
		return true
	}
	// Variables the line itself sets to one plain word: `R=o/r; gh pr checks -R $R` can't make up an option.
	plain, reset := map[string]bool{}, map[string]bool{}
	plainValue := func(v string) bool { return shPlainValRx.MatchString(v) && !strings.HasPrefix(v, "-") }
	for _, c := range commands {
		if argAt(c.words, 0) == "for" && argAt(c.words, 2) == "in" { // `for x in a b c`: plain if every item is
			items := from(c.words, 3)
			if len(items) > 0 && !anyArg(items, func(w string) bool { return !plainValue(w) }) {
				plain[c.words[1]] = true
			} else {
				reset[c.words[1]] = true
			}
			continue
		}
		for _, w := range c.words {
			if m := shPlainSetRx.FindStringSubmatch(w); m != nil {
				if shPlainValRx.MatchString(m[2]) && !strings.HasPrefix(m[2], "-") {
					plain[m[1]] = true
				} else {
					reset[m[1]] = true
				}
			} else if shNameRx.MatchString(w) { // `read X`, `for X in`, `printf -v X`: set some other way
				reset[w] = true
			}
		}
	}
	for r := range reset {
		delete(plain, r)
	}
	for _, c := range commands {
		words := make([]string, len(c.words))
		ruled := false
		for k, w := range c.words {
			words[k] = letOff(w, plain)
			head := words[k]
			if m := shBinRx.FindStringSubmatch(head); m != nil {
				head = m[1]
			} else if tool, ok := venvTool(head); ok {
				head = tool
			}
			ruled = ruled || shOptionRuled[head] || shPythonRx.MatchString(head)
		}
		if !ruled {
			continue
		}
		for k, w := range words {
			if w == "" || (shAssignRx.MatchString(w) && !strings.Contains(w, "$")) {
				continue
			}
			name, _, _ := strings.Cut(w, "=")
			if strings.Contains(w, "$") || // expanded and split: may become several words, any of them an option
				strings.IndexByte("{*?[", w[0]) >= 0 || (w[0] == '\x01' && (k == 0 || !shValued[words[k-1]])) ||
				(w[0] == '-' && shExpandNameRx.MatchString(name)) || (w[0] == '-' && shBraceRx.MatchString(w)) {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- writes that change what runs later

var (
	// Files and folders that decide what trusted programs do: git's own (`core.fsmonitor`, hooks), shell startup
	// files, ssh, folders on PATH, virtual environments, agent and editor settings and the config of package managers.
	// Writing one makes the next `git status` or shell run whatever was put there, so a command that writes to one is
	// not local. Matched without regard to case (macOS and Windows ignore it). A file named HEAD makes a folder a git
	// repository (`git -C r log` obeys r/config), so writing one is protected anywhere.
	shProtectedRx = regexp.MustCompile(`(?i)(?:^|/)\.git(?:/|$)|(?:^|/)\.gitconfig$|(?:^|/)\.config/(?:git|gh|fish|systemd|autostart|nvim|uv|pnpm)(?:/|$)` +
		`|(?:^|/)\.ssh(?:/|$)|(?:^|/)HEAD$|(?:^|/)\.(?:aws|kube)/(?:config|credentials)$|(?:^|/)\.docker/config\.json$` +
		`|(?:^|/)\.(?:bashrc|bash_profile|bash_login|bash_logout|bash_aliases|profile|zshrc|zshenv|zprofile|zlogin` +
		`|zlogout|inputrc|netrc|curlrc|wgetrc|npmrc|yarnrc|yarnrc\.yml|pypirc|tool-versions|condarc|gemrc|terraformrc` +
		`|vimrc|gvimrc|exrc|emacs)$|(?:^|/)\.(?:oh-my-zsh|vim|emacs\.d)(?:/|$)|(?:^|/)Library/Launch(?:Agents|Daemons)(?:/|$)` +
		`|(?:^|/)\.gradle/init\.d(?:/|$)|(?:^|/)\.gradle/init\.gradle(?:\.kts)?$|(?:^|/)uv\.toml$` +
		`|(?:^|/)\.claude/(?:settings(?:\.local)?\.json|hooks|commands|agents|skills|plugins)(?:/|$)|(?:^|/)\.mcp\.json$` +
		`|(?:^|/)\.claude\.json$|(?:^|/)\.(?:husky|githooks)(?:/|$)|(?:^|/)\.?lefthook(?:-local)?\.ya?ml$` +
		`|(?:^|/)\.pre-commit-config\.ya?ml$` +
		`|(?:^|/)\.(?:codex|gemini|cursor|windsurf|codeium)/(?:config\.toml|settings\.json|mcp\.json|hooks(?:\.json)?)(?:/|$)` +
		`|(?:^|/)\.vscode/(?:settings|tasks|launch|extensions)\.json$|(?:^|/)\.envrc$` +
		`|(?:^|/)bunfig\.toml$|(?:^|/)\.cargo/config(?:\.toml)?$|(?:^|/)rust-toolchain(?:\.toml)?$` +
		`|(?:^|/)\.?mise(?:\.local)?\.toml$|(?:^|/)go/env$` +
		`|(?:^|/)pip\.conf$|(?:^|/)\.?venv(?:/|$)|(?:^|/)(?:site|dist)-packages(?:/|$)` +
		`|(?:^|/)(?:site|user)customize\.py$|(?:^|/)node_modules/\.bin(?:/|$)|(?:^|/)shims(?:/|$)` +
		`|(?:^|/)(?:usr/local|opt/homebrew|usr|\.local|\.cargo|go|\.npm-global|\.bun|\.deno|\.yarn|\.volta` +
		`|\.linuxbrew|\.nvm/versions/node/[^/]+)/s?bin(?:/|$)` +
		`|^/s?bin(?:/|$)|^/(?:Users|home)/[^/]+/s?bin(?:/|$)|^(?:~[^/]*|\$HOME|\$\{HOME\})/s?bin(?:/|$)`)
	// Inline code that builds a file name: the code names something on that list. Matched on asciiOnly text: Go's
	// (?i) also folds letters outside ASCII (the Kelvin sign is a k), Python's and JavaScript's don't.
	shLooseProtectedRx = regexp.MustCompile(`(?i)git|ssh|\.[A-Za-z0-9_]*rc\b|\brc\b|profile|zsh|bash|bin\b|venv|bunfig|cargo|pip|packages|\.pth` +
		`|customize|config|head|hook|husky|claude|pre-commit|shim|toolchain|tool-versions|mise|alias|/env\b|launch|systemd` +
		`|autostart|vim|emacs|gradle|docker`)
	// Names that are protected only inside a particular folder (`~/.config` + `fish`, `node_modules` + `.bin`): what
	// copying or moving a folder's contents into that folder can create. Names protected anywhere are checked when made.
	shChildNames = strings.Fields("git gh fish systemd autostart nvim uv pnpm .bin bin sbin shims LaunchAgents LaunchDaemons init.d init.gradle " +
		"config config.toml credentials config.json env site-packages dist-packages hooks settings.json " +
		"settings.local.json tasks.json launch.json extensions.json mcp.json commands agents skills plugins")
	shWriters = wordSet("cp mv ln install tee touch mkdir")
	shEnters  = wordSet("cd pushd popd") // where the line's later relative writes land
	// Programs that can write a file through an option or an argument (the rest of the local programs only read):
	// their options that name a file, a folder or a report are write targets (`--junitxml=`, `--outputFile f`).
	shWriteCapable = wordSet("tsc eslint ruff mypy black pytest jest vitest gofmt gitleaks shellcheck actionlint go cargo npm pnpm yarn bun " +
		"make prettier git sort tree base64 xxd uniq mktemp node tee cp mv ln install mkdir touch sed")
	shOutNameRx = regexp.MustCompile(`(?i)^-?-[A-Za-z0-9.-]*(?:out|report|junit|xml|cache|log-?file|dump|save|write|dest|target|basetemp|profile|trace|file|dir|path|prefix)[A-Za-z0-9.-]*$`)
	// `--cov-report=xml:PATH`: a report type, then the file (not `C:\…`, one letter).
	shTypedValueRx = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]+:([\s\S]+)$`)
	shFindWrites   = wordSet("-fprint -fprint0 -fprintf -fls")
	// Options with those words that take a setting, not a file (`--output-format json`, `--report-level 2`).
	shNotAFileRx = regexp.MustCompile(`(?i)format|level|style|mode|type|kind|colou?r|encoding|limit|max|min|only|size|count|name$`)
	// Programs whose single-dash words are long options (`go test -coverprofile=c.out`).
	shSingleDashLong = wordSet("go gitleaks actionlint gofmt")
	// Programs whose `-o FILE` (or `-oFILE`) is the file they write; elsewhere `-o` means something else (`grep -o`).
	shDashOWrites = wordSet("sort go base64 tree git cargo tsc eslint ruff")
	// Programs whose plain arguments include the file they write: `uniq IN OUT`, `xxd [-r] IN OUT`, `mktemp TEMPLATE`.
	shWritesArgs = wordSet("uniq xxd mktemp")
	// Variables whose value isn't the agent's to choose: a write under one is judged by the rest of its path.
	shEnvDirs = map[string]string{"TMPDIR": "/tmp", "TMP": "/tmp", "TEMP": "/tmp", "RUNNER_TEMP": "/tmp", "PWD": ".", "HOME": "~"}
	// Where a write is not the project's and still harmless: temp folders, and the terminal.
	shTempRx       = regexp.MustCompile(`^/(?:private/)?(?:tmp|var/tmp|var/folders)(?:/|$)|^/dev/(?:null|stdout|stderr|tty|fd/[0-9]+)$`)
	shBraceListRx  = regexp.MustCompile(`\{([^{}]*,[^{}]*)\}`)
	shBraceRangeRx = regexp.MustCompile(`\{([0-9]+)\.\.[0-9]+\}`)
	shRebaseExecRx = regexp.MustCompile(`^(?:-[A-Za-z]*x|--ex)`)
	shAwkPrintToRx = regexp.MustCompile(`printf?\b[^;{}]*>`)
	shOutRx        = regexp.MustCompile(`>{1,2}[|&]?[ \t]*([^ \t\r\n;|&()<>]+)`)
	shWritesRx     = regexp.MustCompile(`\bopen[ \t]*\(|write_text|write_bytes|\.touch|\.mkdir|\.rename|\.replace|copy|move|symlink`)
	shHomeRx       = regexp.MustCompile(`^(?:~[^/]*|\$HOME|\$\{HOME\})/`)
	shHomeBinRx    = regexp.MustCompile(`(?i)^(?:~[^/]*|\$HOME|\$\{HOME\})/s?bin(?:/|$)`)
	shSedInPlaceRx = regexp.MustCompile(`^(?:-[nErsuz]*i[\s\S]*|--in-place[\s\S]*)$`)
	shSedScriptRx  = regexp.MustCompile(`^(?:-[nErsuz]*[ef][\s\S]+|--expression=[\s\S]*|--file=[\s\S]*)$`)
	shStripQuotes  = strings.NewReplacer(`"`, "", "'", "", `\`, "")
	shWinTailRx    = regexp.MustCompile(`::?\$[A-Za-z_]*$|[. ]+$`)
	shShortNameRx  = regexp.MustCompile(`(?:^|/)[^/]*~[0-9]+(?:/|$)`)
	shDriveRx      = regexp.MustCompile(`^[A-Za-z]:\\`)
	shUnquotedDoc  = regexp.MustCompile(`<<-?[ \t]*[^'"\\ \t<]`)
	shGlobRx       = regexp.MustCompile(`[*?\[]`)
	shDynamicRx    = regexp.MustCompile("[$`\x01]")
)

// shAnywhere: judgeLocalIn(command, shAnywhere) counts no folder as outside the project (only protected files count).
const shAnywhere = "*"

// asciiOnly: s with every byte outside ASCII made \x7f, which no rule matches, for the (?i) rules (see shLooseProtectedRx).
func asciiOnly(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 0x80 {
			b[i] = 0x7f
		}
	}
	return string(b)
}

func winName(part string) string {
	for {
		cut := shWinTailRx.ReplaceAllString(part, "")
		if cut == part {
			return part
		}
		part = cut
	}
}

// protectedPath: whether writing this file or folder changes what trusted programs run (see shProtectedRx). fileTool:
// the path comes from a file tool, not a shell word, so a backslash separates folders (Windows) instead of escaping.
func protectedPath(path string, fileTool bool) bool {
	var p string
	if fileTool || shDriveRx.MatchString(path) {
		p = strings.ReplaceAll(path, `\`, "/")
	} else {
		p = shStripQuotes.Replace(path)
	}
	p = strings.TrimPrefix(p, "file://")
	// Windows reads `.git.`, `.git ` and `.git::$INDEX_ALLOCATION` as `.git`, and `GIT~1` is a short name for it. A
	// name with a character the file system ignores or folds to ASCII (see shFoldsRx) counts as protected.
	parts := strings.Split(p, "/")
	for i, part := range parts {
		if part != "." && part != ".." {
			parts[i] = winName(part)
		}
	}
	p = strings.Join(parts, "/")
	if shShortNameRx.MatchString(p) || shFoldsRx.MatchString(p) {
		return true
	}
	if shHomeRx.MatchString(p) && !shHomeBinRx.MatchString(p) {
		p = p[strings.IndexByte(p, '/')+1:]
	}
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	return shProtectedRx.MatchString(asciiOnly(p)) // Go's (?i) would fold the Kelvin sign
}

// Characters a file system ignores in a name (HFS+: zero-width and direction marks, `.g\u200cit` is `.git`) or folds to
// ASCII where it ignores case (`ſ` is `s`, `ı` is `i`, the Kelvin sign is `k`), and fullwidth letters, which Windows
// maps to ASCII: git's own checks for `.git`. Other letters (`/Users/José`) name other files, and are judged as such.
var shFoldsRx = regexp.MustCompile("[\u00ad\u034f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u017f\u0130\u0131\u212a\u212b\uff01-\uff5e]")

var (
	// A patch names its files in its text (Codex apply_patch, unified diffs), to the end of the line: a name can have
	// spaces. Parity: known_local.PATCH_PATH_RE.
	patchPathRx = regexp.MustCompile(`(?m)^(?:\*\*\* (?:Add|Update|Delete) File:|\*\*\* Move to:|\+\+\+ (?:b/)?|--- (?:a/)?)[ \t]*([^\t\r\n]*[^\t\r\n ])`)
	// Argument names that hold a file or folder; under another name, a value counts only if it looks like a path, and
	// never under a name for text (Edit's `new_string` may well read `.venv/`). Matched on asciiOnly names.
	textKeyRx  = regexp.MustCompile(`(?i)string|content|text|body|message|code|data|source|description|comment|query`)
	pathKeyRx  = regexp.MustCompile(`(?i)path|file|dest|target|dir|folder|uri|url|location|output|^out$|^new$|^new_?(?:name|location)$|^to$|^name$`)
	pathLikeRx = regexp.MustCompile(`^(?:[./~\\]|file://|[A-Za-z]:\\|[^:]*/)`)
	whiteRx    = regexp.MustCompile(`[ \t\r\n\f\v]`)
)

// protectedWriteIn: whether a file tool's arguments name a protected file: in any field, nested or JSON-encoded, and
// in a patch. Parity: known_local.protected_write_in.
func protectedWriteIn(value any, key string) bool {
	switch v := value.(type) {
	case map[string]any:
		for k, x := range v {
			if protectedWriteIn(x, k) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if protectedWriteIn(x, key) {
				return true
			}
		}
	case string:
		text := strings.TrimSpace(v)
		if text == "" {
			return false
		}
		if text[0] == '{' || text[0] == '[' {
			var parsed any
			if json.Unmarshal([]byte(text), &parsed) == nil {
				return protectedWriteIn(parsed, key)
			}
		}
		if strings.Contains(text, "\n") || patchPathRx.FindStringIndex(text) != nil && patchPathRx.FindStringIndex(text)[0] == 0 {
			for _, m := range patchPathRx.FindAllStringSubmatch(text, -1) {
				if protectedPath(m[1], true) {
					return true
				}
			}
			return false
		}
		k := asciiOnly(key)
		if textKeyRx.MatchString(k) && !pathKeyRx.MatchString(k) {
			return false
		}
		if pathKeyRx.MatchString(k) || (!whiteRx.MatchString(text) && pathLikeRx.MatchString(text)) {
			return protectedPath(text, true)
		}
	}
	return false
}

// firstVarUse: where `$NAME` or `${NAME}` (not followed by more of a name) first appears in s, or -1.
func firstVarUse(s, name string) int {
	best := -1
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		end := -1
		if strings.HasPrefix(s[i+1:], name) {
			end = i + 1 + len(name)
		} else if strings.HasPrefix(s[i+1:], "{"+name+"}") {
			end = i + 3 + len(name)
		}
		if end >= 0 && !shellWordAt(s, end) {
			best = i
			break
		}
	}
	return best
}

// setPaths: variables the line sets once, to one written-out word, as a command of its own (not `F=a cmd`, not inside
// `( )`), before any use, and sets in no other way: their value is known. The rest it sets are in reset.
func setPaths(command string, commands []*shellCmd) (map[string]string, map[string]bool) {
	values, other := map[string]map[string]bool{}, map[string]bool{}
	for _, c := range commands {
		pure := !anyArg(c.words, func(w string) bool { return !shAssignRx.MatchString(w) })
		for _, w := range c.words {
			if m := shSetOnceRx.FindStringSubmatch(w); m != nil && pure && shPlainValRx.MatchString(m[2]) {
				if values[m[1]] == nil {
					values[m[1]] = map[string]bool{}
				}
				values[m[1]][m[2]] = true
			} else if m := shPlainSetRx.FindStringSubmatch(w); m != nil {
				other[m[1]] = true
			} else if shNameRx.MatchString(w) { // `read X`, `for X in`, `printf -v X`
				other[w] = true
			}
		}
	}
	known := map[string]string{}
	// An assignment counts only where the shell reads one: not `';F='` in quotes (their `=` is made plain here).
	bare, bareOk := maskShellMode(command, "=", true)
	for name, v := range values {
		if len(v) != 1 || other[name] {
			other[name] = true
			continue
		}
		var assigned []int
		if bareOk {
			assigned = regexp.MustCompile(`(?:^|[;&|\n]|&&|\|\|)[ \t]*` + name + `=`).FindStringIndex(bare)
		}
		used := firstVarUse(command, name)
		if assigned != nil && (used < 0 || used > assigned[0]) {
			for value := range v {
				known[name] = value
			}
		} else {
			other[name] = true
		}
	}
	return known, other
}

// putKnown: path with `$NAME`, `${NAME}` and \x01NAME\x02 of known variables (and of shEnvDirs the line doesn't set)
// replaced by their values.
func putKnown(path string, known map[string]string, reset map[string]bool) string {
	value := func(name string) (string, bool) {
		if v, ok := known[name]; ok {
			return v, true
		}
		if v, ok := shEnvDirs[name]; ok && !reset[name] {
			return v, true
		}
		return "", false
	}
	var out strings.Builder
	for i := 0; i < len(path); {
		switch {
		case path[i] == '$':
			if v := shVarRefRx.FindStringSubmatch(path[i:]); v != nil && !shellWordAt(path, i+len(v[0])) {
				if val, ok := value(v[1] + v[2]); ok {
					out.WriteString(val)
					i += len(v[0])
					continue
				}
			}
		case path[i] == '\x01':
			if end := strings.IndexByte(path[i:], '\x02'); end > 0 {
				if val, ok := value(path[i+1 : i+end]); ok {
					out.WriteString(val)
					i += end + 1
					continue
				}
			}
		}
		out.WriteByte(path[i])
		i++
	}
	return out.String()
}

// braces: `{a,b}` as the shell expands it (unnested, at most 64 results); a `{x..y}` range of letters stays as written.
func braces(path string) []string {
	var out []string
	todo := []string{path}
	for len(todo) > 0 && len(out) < 64 {
		p := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		m := shBraceListRx.FindStringSubmatchIndex(p)
		if m == nil {
			m = shBraceRangeRx.FindStringSubmatchIndex(p)
		}
		if m == nil {
			out = append(out, p)
			continue
		}
		for _, alt := range strings.Split(p[m[2]:m[3]], ",") {
			todo = append(todo, p[:m[0]]+alt+p[m[1]:])
		}
	}
	return append(out, todo...)
}

// normPath: path with `.`, `..` and repeated slashes worked out, as the file system reads them; `/` and `~` stay roots.
func normPath(path string) string {
	rooted := strings.HasPrefix(path, "/") || strings.HasPrefix(path, "~")
	var parts []string
	for i, part := range strings.Split(path, "/") {
		if (part == "" || part == ".") && !(i == 0 && part == "" && strings.HasPrefix(path, "/")) {
			continue
		}
		if part == ".." {
			if len(parts) > 0 && parts[len(parts)-1] != ".." && !(len(parts) == 1 && rooted) {
				parts = parts[:len(parts)-1]
			} else if !rooted {
				parts = append(parts, "..")
			}
			continue
		}
		parts = append(parts, part)
	}
	if strings.HasPrefix(path, "/") {
		if len(parts) > 0 && parts[0] == "" {
			parts = parts[1:]
		}
		return "/" + strings.Join(parts, "/")
	}
	if len(parts) == 0 {
		return "."
	}
	return strings.Join(parts, "/")
}

func resolvePath(base, path string) string {
	if strings.HasPrefix(path, "/") || strings.HasPrefix(path, "~") || base == "" {
		return normPath(path)
	}
	return normPath(strings.TrimRight(base, "/") + "/" + path)
}

// outsideProject: whether a resolved path is outside the project (the agent's folder, start) and the temp folders.
func outsideProject(path, start string) bool {
	if start == shAnywhere {
		return false
	}
	if strings.HasPrefix(path, "~") {
		return true
	}
	if strings.HasPrefix(path, "/") {
		if shTempRx.MatchString(path) {
			return false
		}
		root := ""
		if strings.HasPrefix(start, "/") {
			root = normPath(start)
		}
		return !(root != "" && (path == root || strings.HasPrefix(path, strings.TrimRight(root, "/")+"/")))
	}
	return path == ".." || strings.HasPrefix(path, "../")
}

// lineWrites: the files one command line could write, judged together: each must be a written-out path in the project
// or a temp folder, and not one that decides what trusted programs run.
type lineWrites struct {
	known         map[string]string
	reset         map[string]bool
	start         string
	globs, braced bool
	bases         []string
}

func newLineWrites(command string, commands []*shellCmd, start string) *lineWrites {
	w := &lineWrites{start: start, bases: []string{start}}
	if start == shAnywhere {
		w.bases[0] = "" // the sentinel is no folder
	}
	w.known, w.reset = setPaths(command, commands)
	// The shell expands `*?[` and `{` only where they aren't quoted: `mkdir -p "app/[slug]"` names one folder.
	masked, ok := maskShell(command, "<>")
	w.globs = !ok || shGlobRx.MatchString(masked)
	w.braced = !ok || strings.Contains(masked, "{")
	return w
}

func (w *lineWrites) dynamic(path string) bool {
	return shDynamicRx.MatchString(path) || (w.globs && shGlobRx.MatchString(path)) || (w.braced && strings.Contains(path, "{"))
}

func (w *lineWrites) unsafe(target string) bool {
	target = putKnown(target, w.known, w.reset)
	expanded := []string{target}
	if w.braced {
		expanded = braces(target)
	}
	for _, p := range expanded {
		if w.dynamic(p) || protectedPath(p, false) {
			return true
		}
		if w.start != shAnywhere && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~") && strings.Split(normPath(p), "/")[0] == ".." {
			return true // above whichever folder it is written from
		}
		for _, base := range w.bases {
			if w.dynamic(base) {
				return true
			}
			if r := resolvePath(base, p); protectedPath(r, false) || outsideProject(r, w.start) {
				return true
			}
		}
	}
	return false
}

// linkSource: `ln`'s target is not written, but a link to a protected folder, to one outside the project, or to a
// folder that holds protected files (`~/.config`, `node_modules`) makes a second name for them.
func (w *lineWrites) linkSource(source string) bool {
	for _, p := range braces(putKnown(source, w.known, w.reset)) {
		if w.dynamic(p) || protectedPath(p, false) || w.unsafe(p) || w.holdsProtected(p) {
			return true
		}
	}
	return false
}

func (w *lineWrites) holdsProtected(folder string) bool {
	f := strings.TrimRight(folder, "/")
	if f == "" {
		f = "/"
	}
	for _, n := range shChildNames {
		if w.unsafe(f+"/"+n) && !protectedPath(n, false) {
			return true
		}
	}
	return false
}

// into: copying or moving source into the folder dest creates dest/<name>: `mv fish ~/.config/`.
func (w *lineWrites) into(dest, source string) bool {
	trimmed := strings.TrimRight(source, "/")
	name := trimmed[strings.LastIndexByte(trimmed, '/')+1:]
	folder := strings.TrimRight(dest, "/")
	if name != "" && name != "." && name != ".." && !w.dynamic(name) && w.unsafe(folder+"/"+name) {
		return true
	}
	// Or its contents land there: `mv d .claude` when there is no .claude yet, `cp -T`, BSD `cp -R d/ dest`.
	return w.holdsProtected(dest)
}

// commandHead: a command's program and arguments as judgeShellCmd reads them: past assignments, `time`, `nohup`,
// `timeout 5` and a /bin/ or virtual-environment path.
func commandHead(words []string) (string, []string) {
	i := 0
	for i < len(words) && (shAssignRx.MatchString(words[i]) || shReserved[words[i]]) {
		i++
	}
	words = words[i:]
	for len(words) > 0 {
		head := words[0]
		if m := shBinRx.FindStringSubmatch(head); m != nil {
			head = m[1]
		} else if tool, ok := venvTool(head); ok {
			head = tool
		}
		switch {
		case head == "time" || head == "nohup":
			words = words[1:]
		case head == "timeout" && len(words) > 1:
			words = words[2:]
		default:
			return head, words[1:]
		}
	}
	return "", nil
}

// outTargets: the files a command's options or arguments say it writes.
func outTargets(head string, args []string) []string {
	var out []string
	if !shWriteCapable[head] && head != "find" && !shPythonRx.MatchString(head) {
		return out
	}
	for i, a := range args {
		name, value, eq := strings.Cut(a, "=")
		long := strings.HasPrefix(a, "--") || (shSingleDashLong[head] && strings.HasPrefix(a, "-") && len(name) > 2)
		switch {
		case long && shOutNameRx.MatchString(asciiOnly(name)) && !shNotAFileRx.MatchString(asciiOnly(name)):
			var values []string
			if eq {
				values = []string{value}
			} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				values = []string{args[i+1]}
			}
			out = append(out, values...)
			for _, v := range values {
				if m := shTypedValueRx.FindStringSubmatch(v); m != nil {
					out = append(out, m[1])
				}
			}
		case shDashOWrites[head] && a == "-o":
			if i+1 < len(args) {
				out = append(out, args[i+1])
			}
		case shDashOWrites[head] && strings.HasPrefix(a, "-o") && !strings.HasPrefix(a, "--"):
			out = append(out, a[2:])
		case (head == "gitleaks" && a == "-r") || (head == "find" && shFindWrites[a]):
			if i+1 < len(args) {
				out = append(out, args[i+1])
			}
		}
	}
	if shWritesArgs[head] {
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				out = append(out, a)
			}
		}
	}
	return out
}

// sedFiles: the files `sed -i` edits: its plain words past the script (`-e S`, `-f F` or the first plain word). BSD sed
// reads a word after `-i` as a backup suffix (`-i ”`, `-i .bak`) and GNU sed as the script: both readings count.
func sedFiles(args []string, bsd bool) []string {
	var files []string
	script := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-e" || a == "-f" || a == "--expression" || a == "--file":
			script = true
			i++
		case shSedScriptRx.MatchString(a):
			script = true
		case bsd && a == "-i" && i+1 < len(args) && (args[i+1] == "" || strings.HasPrefix(args[i+1], ".")):
			files = append(files, sedFiles(args, false)...)
			i++
		case !strings.HasPrefix(a, "-") || a == "-":
			if script {
				files = append(files, a)
			} else {
				script = true
			}
		}
	}
	return files
}

// gitDir: the folder git works in, from its `-C` options (each relative to the one before).
func gitDir(args []string) string {
	here := ""
	for i := 0; i < len(args) && strings.HasPrefix(args[i], "-"); {
		if args[i] == "-C" && i+1 < len(args) {
			d := args[i+1]
			if here == "" || strings.HasPrefix(d, "/") || strings.HasPrefix(d, "~") {
				here = d
			} else {
				here = strings.TrimRight(here, "/") + "/" + d
			}
		}
		if args[i] == "-C" || args[i] == "-c" {
			i += 2
		} else {
			i++
		}
	}
	return here
}

// gitRest: git's arguments past its own options (`-C dir`, `-c name=value`, `--no-pager`).
func gitRest(args []string) []string {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if args[i] == "-C" || args[i] == "-c" {
			i += 2
		} else {
			i++
		}
	}
	return from(args, i)
}

// substitutions: the text of every `$(…)` and `…` the shell runs (a redirect in one writes a file too): where the mask
// marks one, and anywhere in a line with an unquoted heredoc, whose body the shell expands.
func substitutions(command string) []string {
	masked, ok := maskShellMode(command, "", true)
	if !ok || len(masked) != len(command) || shUnquotedDoc.MatchString(command) {
		return rawSubstitutions(command)
	}
	var out []string
	for i, n := 0, len(masked); i < n-1; {
		if (masked[i] == '$' || masked[i] == '\x01') && masked[i+1] == '_' {
			j := i + 1
			for j < n && masked[j] == '_' {
				j++
			}
			piece := command[i:j]
			if strings.HasPrefix(piece, "$(") && strings.HasSuffix(piece, ")") {
				out = append(out, piece[2:len(piece)-1])
			} else if len(piece) >= 2 && piece[0] == '`' && piece[len(piece)-1] == '`' {
				out = append(out, piece[1:len(piece)-1])
			}
			i = j
		} else {
			i++
		}
	}
	return out
}

func rawSubstitutions(command string) []string {
	var out []string
	for i, n := 0, len(command); i < n; {
		switch {
		case strings.HasPrefix(command[i:], "$(") && !strings.HasPrefix(command[i:], "$(("):
			j := rawClose(command, i+2)
			out = append(out, command[i+2:j-1])
			i = j
		case command[i] == '`':
			j := strings.IndexByte(command[i+1:], '`')
			if j < 0 {
				return out
			}
			out = append(out, command[i+1:i+1+j])
			i += j + 2
		default:
			i++
		}
	}
	return out
}

// rawClose: past the `)` that closes a `$(` whose body starts at j, skipping quoted text; the line's end if none.
func rawClose(command string, j int) int {
	depth, n := 1, len(command)
	for j < n && depth > 0 {
		c := command[j]
		if c == '\'' || c == '"' {
			if k := strings.IndexByte(command[j+1:], c); k >= 0 {
				j += k + 2
			} else {
				j = n
			}
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		}
		j++
	}
	return j
}

// redirects: redirect targets: the line's own, and those in every substitution it runs, however deep. Past a budget
// of work the answer is a target that is never safe (`$`), not a partial list.
func redirects(command string) []string {
	var found []string
	todo, seen, work := []string{command}, map[string]bool{}, 0
	for len(todo) > 0 {
		line := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if seen[line] {
			continue
		}
		seen[line] = true
		work += len(line)
		if len(seen) > 256 || work > 8*len(command)+4096 {
			return append(found, "$")
		}
		text, ok := maskShell(line, "<>")
		if !ok {
			text = line
		}
		for _, m := range shOutRx.FindAllStringSubmatch(text, -1) {
			if t := m[1]; t != "/dev/null" && t != "-" && !allDigits(t) {
				found = append(found, t)
			}
		}
		todo = append(todo, substitutions(line)...) // their text is masked away above
	}
	return found
}

// protectedIn: whether inline code may write a file it doesn't name in writing, or names a protected one.
// A writer that isn't called where it is named (`o = open`, `io.FileIO`) can't be followed: its file is never known.
// Python's strings (also triple-quoted, with escapes) and comments: text, not code.
var pyTextRx = regexp.MustCompile("'''[\\s\\S]*?'''|\"\"\"[\\s\\S]*?\"\"\"|'(?:[^'\\\\\\n]|\\\\.)*'|\"(?:[^\"\\\\\\n]|\\\\.)*\"|#[^\\n]*")

var shHiddenWriterRx = regexp.MustCompile(`FileIO|\bopen\b(?:[^ \t(]|[ \t]+[^ \t(]|[ \t]*$)`)

func protectedIn(code, start string) bool {
	if shHiddenWriterRx.MatchString(pyTextRx.ReplaceAllString(code, "''")) {
		return true
	}
	return shWritesRx.MatchString(code) && (shLooseProtectedRx.MatchString(asciiOnly(code)) || !writtenPathsOk(code, start))
}

var (
	// Calls that write a file, and where the file's name is: the first argument, or the object the method is on.
	pyWriteCallRx = regexp.MustCompile(`\b(open|io\.open|os\.open|codecs\.open|os\.(?:rename|replace|renames|link|symlink|makedirs|mkdir|mkfifo|truncate)` +
		`|shutil\.(?:copy[A-Za-z0-9_]*|move))[ \t]*\(` +
		`|\.(write_text|write_bytes|touch|mkdir|rename|replace|symlink_to|hardlink_to|open)[ \t]*\(`)
	pyNamedRx     = regexp.MustCompile(`^(?:(?:pathlib\.)?Path[ \t]*\()?[ \t]*[rR]?(?:'([^'\\\n]*)'|"([^"\\\n]*)")[ \t]*\)?$`)
	pyAssignRx    = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=([^\n]*)$`)
	pyReboundRx   = regexp.MustCompile(`\b(?:for|as|global|nonlocal)[ \t]+([A-Za-z_][A-Za-z0-9_]*)|\b([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:[-+*/%|&^]|:)=`)
	pyReadModeRx  = regexp.MustCompile(`^(?:mode[ \t]*=[ \t]*)?[rR]?['"][rbt]*['"]$`)
	pyReadMode2Rx = regexp.MustCompile(`^(?:mode[ \t]*=[ \t]*)?['"][rbt]*['"]$`)
	pyReceiverRx  = regexp.MustCompile(`((?:(?:pathlib\.)?Path[ \t]*\([^()]*\))|[A-Za-z_][A-Za-z0-9_]*)[ \t]*\.$`)
)

const pySpace = " \t\n\r\f\v"

// pyArgs: the top-level arguments of the call whose `(` is at code[i].
func pyArgs(code string, i int) []string {
	depth, start := 0, i+1
	var args []string
	for j := i; j < len(code); j++ {
		switch c := code[j]; {
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
			if depth == 0 {
				return append(args, strings.Trim(code[start:j], pySpace))
			}
		case c == ',' && depth == 1:
			args = append(args, strings.Trim(code[start:j], pySpace))
			start = j + 1
		case c == '\'' || c == '"':
			if k := strings.IndexByte(code[j+1:], c); k >= 0 {
				j += k + 1
			} else {
				j = len(code)
			}
		}
	}
	return args
}

// writtenPathsOk: every file the code writes is named by a string written out in it (or a name set once to one, or a
// `Path('…')`), and is one the shell rules would let a command write: no name built at run time.
func writtenPathsOk(code, start string) bool {
	literal, counts := map[string]string{}, map[string]int{}
	statements := strings.ReplaceAll(strings.ReplaceAll(code, "\r", "\n"), ";", "\n") // one statement each
	for _, m := range pyAssignRx.FindAllStringSubmatch(statements, -1) {
		rest := m[2]
		if rest == "" || rest[0] == '=' { // `x == y` compares
			continue
		}
		counts[m[1]]++
		if value := strings.Trim(rest, " \t"); value != "" {
			if v := pyNamedRx.FindStringSubmatch(value); v != nil {
				literal[m[1]] = v[1] + v[2]
			}
		}
	}
	for _, m := range pyReboundRx.FindAllStringSubmatch(code, -1) {
		counts[m[1]+m[2]] += 2
	}
	named := func(expr string) (string, bool) {
		expr = strings.Trim(expr, pySpace)
		if m := pyNamedRx.FindStringSubmatch(expr); m != nil {
			return m[1] + m[2], true
		}
		if shNameRx.MatchString(expr) && counts[expr] == 1 {
			v, ok := literal[expr]
			return v, ok
		}
		return "", false
	}
	for _, m := range pyWriteCallRx.FindAllStringSubmatchIndex(code, -1) {
		args := pyArgs(code, m[1]-1)
		var paths []string
		if m[2] >= 0 { // a function: the file is its first argument (both, for a copy or a move)
			fn := code[m[2]:m[3]]
			if fn == "open" || fn == "io.open" || fn == "codecs.open" {
				mode := "'r'"
				if len(args) > 1 {
					mode = args[1]
				}
				if pyReadModeRx.MatchString(mode) {
					continue // reading
				}
			}
			if startsAny(fn, "shutil.", "os.rename", "os.replace", "os.link", "os.symlink") {
				paths = args[:min(2, len(args))]
			} else {
				paths = args[:min(1, len(args))]
			}
		} else { // a method: the file is what it is called on (`Path('a').write_text`, `p.write_text`)
			method := code[m[4]:m[5]]
			if method == "replace" && len(args) > 1 {
				continue // `str.replace(old, new)`, not `Path.replace(target)`
			}
			if method == "open" && len(args) > 0 && pyReadMode2Rx.MatchString(args[0]) {
				continue
			}
			paths = []string{"?"}
			if r := pyReceiverRx.FindStringSubmatch(code[:m[0]+1]); r != nil {
				paths = []string{r[1]}
			}
			if (method == "rename" || method == "replace" || method == "symlink_to" || method == "hardlink_to") && len(args) > 0 {
				paths = append(paths, args[0])
			}
		}
		if len(paths) == 0 {
			paths = []string{"?"}
		}
		for _, expr := range paths {
			name, ok := named(expr)
			if !ok || protectedPath(name, false) || outsideProject(normPath(name), start) {
				return false
			}
		}
	}
	return true
}

// writesProtected: whether the line may write a file outside the project (the folder start), a protected one, or one
// it doesn't name in writing.
func writesProtected(command string, commands []*shellCmd, start string) bool {
	w := newLineWrites(command, commands, start)
	targets := redirects(command)
	writes := len(targets) > 0
	for _, c := range commands {
		head, args := commandHead(c.words)
		if head == "sed" && anyArg(args, shSedInPlaceRx.MatchString) {
			targets = append(targets, sedFiles(args, true)...)
			writes = true
			continue
		}
		if shEnters[head] {
			var folders []string
			for _, a := range args {
				if a != "" && (a == "-" || !strings.HasPrefix(a, "-")) {
					folders = append(folders, a)
				}
			}
			switch {
			case head == "popd" || (head == "pushd" && len(folders) == 0) || argAt(folders, 0) == "-":
				folders = []string{"$OLDPWD"} // the folder before: not known here
			case head == "cd" && len(folders) == 0:
				folders = []string{"~"}
			}
			a := putKnown(folders[0], w.known, w.reset)
			last := w.bases[len(w.bases)-1]
			if w.dynamic(a) || w.dynamic(last) {
				w.bases = append(w.bases, "$"+a)
			} else {
				w.bases = append(w.bases, resolvePath(last, a))
			}
			continue
		}
		found := outTargets(head, args)
		if head == "git" {
			var rest []string
			for _, a := range gitRest(args) {
				if !strings.HasPrefix(a, "-") {
					rest = append(rest, a)
				}
			}
			if len(rest) > 0 && (rest[0] == "mv" || rest[0] == "worktree") {
				here := gitDir(args) // `git -C ../other worktree add wt` writes ../other/wt
				for _, t := range rest[1:] {
					if here != "" && !strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "~") {
						t = here + "/" + t
					}
					found = append(found, t)
				}
			}
		}
		if shWriters[head] {
			var plain []string
			for i := 0; i < len(args); i++ {
				a := args[i]
				switch {
				case strings.HasPrefix(a, "--"):
					name, value, eq := strings.Cut(a, "=")
					if eq {
						found = append(found, value)
					} else if len(name) > 3 && strings.HasPrefix("--target-directory", name) && i+1 < len(args) {
						i++
						found = append(found, args[i])
					}
				case strings.HasPrefix(a, "-") && a != "-":
					found = append(found, a[min(2, len(a)):]) // `cp -t.git/hooks f`: an attached short option's value
					if a == "-t" && i+1 < len(args) {
						i++
						found = append(found, args[i])
					}
				default:
					plain = append(plain, a)
				}
			}
			switch {
			case head == "ln":
				if len(plain) > 1 && anyArg(plain[:len(plain)-1], w.linkSource) {
					return true
				}
				if len(plain) > 1 {
					found = append(found, plain[len(plain)-1])
				} else {
					found = append(found, plain...)
				}
			case (head == "cp" || head == "mv" || head == "install") && len(plain) > 1:
				dest := plain[len(plain)-1]
				found = append(found, dest)
				for _, s := range plain[:len(plain)-1] {
					for _, p := range braces(s) {
						if protectedPath(p, false) {
							return true // `mv .git/config x`
						}
					}
					if w.into(dest, s) {
						return true
					}
				}
			default:
				found = append(found, plain...)
			}
		}
		n := 0
		for _, t := range found {
			if t != "" && t != "-" {
				found[n] = t
				n++
			}
		}
		found = found[:n]
		writes = writes || n > 0 || shWriters[head] || shPythonRx.MatchString(head)
		if anyArg(found, w.unsafe) {
			return true
		}
	}
	if anyArg(targets, w.unsafe) {
		return true
	}
	// A program that names its own files (inline Python, a build) writes where the line has gone.
	return writes && anyArg(w.bases[1:], func(b string) bool {
		return w.dynamic(b) || protectedPath(b, false) || outsideProject(b, start)
	})
}

// ---------------------------------------------------------------- test runners and checkers

func venvTool(w string) (string, bool) {
	if m := shVenvRx.FindStringSubmatch(w); m != nil {
		return m[1], true
	}
	return "", false
}

// outsideArgs: whether a file or folder named here (not an option) is outside the working directory.
func outsideArgs(args []string) bool {
	return anyArg(args, func(a string) bool { return !strings.HasPrefix(a, "-") && shOutsideRx.MatchString(a) })
}

// toolArgsOk: the options of a test runner or checker that run or load another program, refused wherever it's run from.
func toolArgsOk(head string, args []string) bool {
	if head == "pytest" { // `-p no:cacheprovider` turns a plugin off; any other `-p` loads one
		for i, a := range args {
			if strings.HasPrefix(a, "-p") && !strings.HasPrefix(a, "-pno:") &&
				!(a == "-p" && strings.HasPrefix(argAt(args, i+1), "no:")) {
				return false
			}
		}
	}
	if other := shRunsOther[head]; anyArg(args, func(a string) bool { return startsAny(a, other...) }) {
		return false
	}
	loads := shLoadsFile[head]
	for i, a := range args {
		if loads == nil || !startsAny(a, loads...) {
			continue
		}
		var value string
		switch {
		case strings.Contains(a, "="):
			_, value, _ = strings.Cut(a, "=")
		case strings.HasPrefix(a, "--") || len(a) == 2:
			value = argAt(args, i+1)
		default:
			value = a[2:]
		}
		if value == "" || strings.HasPrefix(value, "-") || shOutsideRx.MatchString(value) || strings.ContainsAny(value, "$`") {
			return false
		}
	}
	return true
}
