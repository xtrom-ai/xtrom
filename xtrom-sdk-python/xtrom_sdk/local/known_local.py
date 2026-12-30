"""Shell commands that only do ordinary local development work.

After untrusted input a shell command runs without asking only when every command in it is on this list. The line is
read the way a shell reads it (destructive.py's reader), so quoted text is not mistaken for a command and a command
hidden by quotes, substitutions or wrappers is still judged. Anything not recognised, or not readable, is not local.
Mirrors src/local/known-local.ts rule for rule; shared cases in xtrom-engine/known_local_cases.json.
"""

from __future__ import annotations

import functools
import json
import re

from .destructive import _close, _commands, _tick
from .inline_python import only_edits_files

_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\+?=[^\0]*")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Variables a program or the shell reads to decide what to run, what to load or where to connect. Whole families are
# refused (git's, ssh's, go's, npm's, the proxies, anything naming a path, flags or a config file) rather than each
# name, because a list of names always misses one (`XDG_CONFIG_HOME` gives git a new config, `SSH_ASKPASS` runs a
# program). A variable an application defines for itself (`LOG_LEVEL`, `DATABASE_URL`) is not in any family.
_RISKY_VAR_RE = re.compile(
    r"(?:GIT|GH|SSH|XDG|GO|CGO|GOOGLE|CARGO|RUST|RUSTUP|NPM|npm|YARN|BUN|DENO|NODE|PNPM|COREPACK|PYTHON|PIP|UV|POETRY"
    r"|CONDA|VIRTUAL|PYTEST|TOX|JEST|VITEST|ESLINT|PRETTIER|TS|PERL|RUBY|GEM|BUNDLE|JAVA|JDK|MAVEN|GRADLE|LD|DYLD"
    r"|DOCKER|KUBE|AWS|AZURE|CLOUDSDK|CURL|WGET|HTTP|HTTPS|ALL|FTP|SOCKS|LESS|MAN|GNUPG|GPG|OPENSSL|SSL|REQUESTS"
    r"|MAKE|GNUMAKE|MYPY|RUFF|BLACK|RIPGREP|JQ|BASH|ZSH|SHELL|HIST|EMACS|VIM|SUDO|DBUS)[A-Za-z0-9_]*"
    r"|[A-Za-z]+_(?:PROXY|proxy)|.*(?:PATH|FLAGS|OPTS|OPTIONS|_HOME|DIR|ASKPASS|RC|CONFIG|_FILE|SOCK|PRELOAD|INIT"
    r"|STARTUP|COMMAND|WRAPPER|EDITOR|PAGER|BROWSER|SHELL)"
    r"|IFS|NF|ENV|PROMPT_COMMAND|PS[0-4]|HOME|CC|CXX|CPP|AR|AS|NM|STRIP|RANLIB|OBJCOPY|VISUAL|TERMINFO|DISPLAY"
    r"|XAUTHORITY|MAKEFILES|RUSTC|RUSTDOC"
)
# Known not to change what runs. PYTHONPATH can only add modules the agent could write into the project anyway.
_HARMLESS_VARS = frozenset(
    (
        "NODE_ENV PYTHONPATH PYTHONUNBUFFERED PYTHONDONTWRITEBYTECODE PYTHONHASHSEED PYTHONIOENCODING PYTHONUTF8 "
        "PYTHONWARNINGS PYTHONFAULTHANDLER PYTHONDEVMODE NO_COLOR FORCE_COLOR CI TERM COLUMNS LINES LANG LANGUAGE TZ "
        "DEBUG RUST_BACKTRACE RUST_LOG RUST_TEST_THREADS CGO_ENABLED GOOS GOARCH TMPDIR"
    ).split(" ")
)


def _risky_var(name: str) -> bool:
    return name not in _HARMLESS_VARS and not name.startswith("LC_") and bool(_RISKY_VAR_RE.fullmatch(name))


_RESERVED = frozenset("{ } ! if then elif else do while until".split(" "))
_ENDS = frozenset("done fi } )".split(" "))
_BIN_RE = re.compile(r"(?:/usr/local|/opt/homebrew|/usr)?/bin/([A-Za-z0-9_.+-]+)")
# A virtual environment named by a written-out path. Making one (any path through a `.venv` or `venv` folder) is a
# protected write, which asks after outside content; one checked out with the project is project code, like its tests.
_VENV_DIR = r"(?:[^ \t\r\n$`*?\[{]*/)?"
_VENV_RE = re.compile(_VENV_DIR + r"\.?venv/bin/(python[0-9.]*|pytest|ruff|mypy|black)")
_ACTIVATE_RE = re.compile(_VENV_DIR + r"\.?venv/bin/activate")

# Programs that can't run another program, reach the network or remove files, whatever their arguments.
_PLAIN = frozenset(
    (
        "ls pwd echo cat head tail wc grep egrep fgrep uniq cut tr diff tree which file stat du df date true false cd "
        "mkdir touch cp mv ln jq basename dirname realpath readlink sleep test [ [[ : exit return break continue "
        "shift wait seq tac rev nl column paste comm join fold expand tee md5 md5sum shasum sha256sum cksum base64 xxd "
        "hexdump od strings cmp uname whoami id ps pgrep sw_vers mktemp rmdir pushd popd type tsc eslint ruff mypy "
        "black pytest jest vitest gofmt shellcheck actionlint gitleaks unset"
    ).split(" ")
)
_XARGS = frozenset("grep egrep fgrep cat wc ls head tail stat file basename dirname echo du".split(" "))
_NAMED = frozenset("export local declare typeset readonly read".split(" "))
_GIT = frozenset(
    (
        "status diff log show add commit branch checkout switch restore stash rev-parse merge rebase blame ls-files mv "
        "rm init tag grep cat-file ls-tree merge-base describe shortlog rev-list for-each-ref name-rev reflog "
        "cherry-pick submodule apply check-ignore symbolic-ref count-objects diff-tree show-ref fetch pull ls-remote "
        "config remote worktree"
    ).split(" ")
)
_GIT_REMOTE_OPTIONS = frozenset(
    "-q --quiet --all --prune -p --tags --no-tags --rebase --no-rebase --ff-only --unshallow --autostash --heads "
    "--refs --exit-code --symref -v --verbose".split(" ")
)
_RUNNERS = {
    "npm": frozenset("test t run lint build".split(" ")),
    "pnpm": frozenset("test t run lint build".split(" ")),
    "yarn": frozenset("test run lint build".split(" ")),
    "bun": frozenset("test run".split(" ")),
    "cargo": frozenset("test build check fmt clippy".split(" ")),
    "go": frozenset("test build vet fmt".split(" ")),
}
# Options that make one of these programs run something else, matched by prefix (long options can be shortened).
_RUNS_OTHER = {
    "rg": ("--pre", "--hostname-bin"),
    "sort": ("--co", "--files0"),
    "find": ("-exec", "-execdir", "-delete", "-ok", "-okdir"),
    "make": ("--ev", "--fi", "--mak", "-f", "-E", "-I", "--inc"),
    "npm": ("--sc", "--node", "--us", "--gl"),
    "pnpm": ("--sc", "--node", "--us", "--gl"),
    "yarn": ("--sc", "--use"),
    "bun": ("--shell", "--preload", "-r"),
    "cargo": ("--config",),
    "go": ("-exec", "--exec", "-toolexec", "--toolexec", "-vettool", "--vettool"),
    "prettier": ("--plugin", "--config"),
    "mypy": ("--python-e",),  # runs the interpreter it names
    "actionlint": ("-shellcheck", "--shellcheck", "-pyflakes", "--pyflakes"),
    "pytest": ("-o", "--override-ini", "--pdbcls", "--pyargs"),
    "vitest": ("--api", "--ui", "--inspect", "--browser"),  # starts a server or a browser
}
# Options that load a file as code (a config, plugin, setup file or reporter). One in the working directory is
# project code, like a test file; one named outside it, or worked out by the shell, is not local.
_LOADS_FILE = {
    "mypy": ("--con",),
    "eslint": ("-c", "--conf", "--rulesd", "--plugin", "--resolve-plugins", "-f", "--fo", "--parser"),
    "pytest": ("-c", "--config-file", "--rootdir", "--confcutdir"),
    "jest": (
        "-c",
        "--config",
        "--setup",
        "--globalS",
        "--globalT",
        "--testR",
        "--testE",
        "--testS",
        "--rep",
        "--trans",
        "--ro",
        "--preset",
        "--resolver",
        "--runner",
        "--watchP",
        "--snapshotR",
        "--proj",
        "--filter",
        "--module",
    ),
    "vitest": (
        "-c",
        "--config",
        "--globalS",
        "-r",
        "--root",
        "--dir",
        "--env",
        "--rep",
        "--outputF",
        "--setup",
        "--pool",
        "--workspace",
    ),
}
# Test runners run the files they're given: only ones in the working directory count.
_RUNS_FILES = frozenset("pytest jest vitest".split(" "))
_OUTSIDE_RE = re.compile(r"^(?:/|~|\$)|(?:^|/)\.\.(?:/|$)")
# `node --test` options that only choose tests or how they're reported.
_NODE_TEST_RE = re.compile(
    r"--test-(?:name|skip)-pattern(?:=.*)?|--test-only|--test-concurrency=[0-9]+|--test-timeout=[0-9]+"
    r"|--test-force-exit|--test-update-snapshots|--experimental-test-coverage|--test-reporter=(?:spec|tap|dot|junit|lcov)"
    r"|--no-warnings|--enable-source-maps|--experimental-strip-types"
)
_PY_MODULES = frozenset("pytest unittest mypy ruff black json.tool py_compile compileall".split(" "))
_GH = {
    "pr": frozenset("view list checks status diff".split(" ")),
    "issue": frozenset("view list status".split(" ")),
    "run": frozenset("view list watch".split(" ")),
    "release": frozenset("view list".split(" ")),
    "repo": frozenset("view list".split(" ")),
    "workflow": frozenset("view list".split(" ")),
    "label": frozenset({"list"}),
}
_GH_API_FLAGS = frozenset("--paginate --slurp -i --include --silent --allow-escape-sequences".split(" "))
_GH_API_VALUED = frozenset("-q --jq -t --template --cache".split(" "))

_OPTION_IN_VAR_RE = re.compile(r"(?:^|[ \t\n;&|(])[A-Za-z_][A-Za-z0-9_]*=[\"']?-")
_SPLIT_OPTION_RE = re.compile(r"(?:^|[ \t\n;&|(])[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*|'[^']*)[ \t\n]-")
_TAKES_VAR_RE = re.compile(
    r"\b(?:rg|sort|find|make|npm|pnpm|yarn|bun|cargo|go|git|prettier|sed|awk|gh|xargs)\b[^;|&\n]*[ \t]\$", re.A
)
_SED_LAST_RE = re.compile(r"\$[pdqQ=](?![A-Za-z0-9_])")
_TARGET_RE = re.compile(r"[<>]&?[ \t]*([^ \t\r\n;|&()<>]+)")
_ONE_VAR_RE = re.compile(r"\$(?:\{[A-Za-z0-9_]+\}|[A-Za-z0-9_]+)(?:/[^$`]*)?")


def _word_char(c: str) -> bool:
    return c.isascii() and (c.isalnum() or c == "_")


def _joined_in_var(text: str) -> bool:
    """A variable set from text joined to another variable (`X=t$Y`), which could spell /dev/tcp. One pass: a pattern
    for this backtracks on a long line, and a hook that runs past the agent's time limit is skipped."""
    n, i, end, stop = len(text), 1, 0, 0  # where this word ends, and where a `${…` in it does: each looked for once
    while i < n:
        if text[i] != "=":
            i += 1
            continue
        named, k = False, i - 1
        while k >= 0 and _word_char(text[k]) and not named:
            named = not text[k].isdigit()
            k -= 1
        if not named:
            i += 1
            continue
        end = max(end, i + 1)
        while end < n and text[end] not in " \t\r\n;|&":
            end += 1
        at = text.rfind("$(", i + 1, end)
        if at >= 0:
            i = at + 2  # only an assignment after it can count
            continue
        for k in range(i + 1, min(end, n - 1)):
            if text[k] != "$":
                if _word_char(text[k]) and text[k] != "_" and text[k + 1] == "$":
                    return True
                continue
            if text[k + 1] != "{":
                continue
            stop = max(stop, k + 2)
            while stop < n and text[stop] not in "} \t\r\n":
                stop += 1
            after = text[stop + 1] if stop + 1 < n else ""
            if text[stop : stop + 1] == "}" and (after == "$" or (_word_char(after) and after != "_")):
                return True
        i = end + 1  # the rest of this word has been read
    return False


def _array_runs(command: str) -> bool:
    """Whether an array index holds a command (`a[$(cmd)]`): bash runs it when it evaluates the index, even from inside
    quotes. One pass, for the same reason as _joined_in_var."""
    opened = False
    for k, c in enumerate(command):
        if c in "]\n":
            opened = False
        elif c == "[" and k and _word_char(command[k - 1]):
            opened = True
        elif opened and (c == "`" or (c == "$" and command[k + 1 : k + 2] == "(")):
            return True
    return False


def _hidden_socket(command: str) -> bool:
    """Whether a redirect could open bash's /dev/tcp or /dev/udp, spelled out or put together from pieces."""
    if "<" not in command and ">" not in command:
        return False
    text = re.sub(r"[\"'\\]", "", command)
    if re.search(r"/dev/(?:tcp|udp)|/dev/[^ \t\r\n;|&()]*[$*?\[{]", text):
        return True
    variable = False
    for target in _TARGET_RE.findall(text):
        if re.search(r"/(?:tcp|udp)/", target):
            return True
        if "$" in target:
            if not _ONE_VAR_RE.fullmatch(target):
                return True
            variable = True
    return variable and bool(re.search(r"\b(?:tcp|udp)\b", text, re.A) or _joined_in_var(text))


# ---------------------------------------------------------------- what the shell still expands

# Programs whose options this file judges one by one. Bash expands a word before the program sees it, so an option can
# come out of a variable (`rg $X`), braces (`rg {--pre=sh,x}`) or a file name (`rg x *` beside a file called `--pre=sh`)
# that the checks never saw written.
_OPTION_RULED = frozenset(
    (
        "rg sort find make npm pnpm yarn bun cargo go git prettier sed awk gh xargs node pytest mypy eslint jest "
        "vitest actionlint"
    ).split(" ")
)
_EXPANDS = "*?[]{},$~"
# Options whose next word is their value, so a quoted expansion there can't become an option.
_VALUED = frozenset(
    (
        "-m --message -e --regexp -g --glob -t --type -k -name -iname -path -ipath --title -b --body -q --jq --author "
        "--grep -S -G -A -B -C -F --format --pretty -n --max-count -R --repo"
    ).split(" ")
)
_BRACE_RE = re.compile(r"\{[^{}]*(?:,|\.\.)[^{}]*\}")
_PLAIN_VALUE = r"[A-Za-z0-9_./:@%+,=-]*"  # one word, whatever IFS is by default


def _blank(text: str, extra: str = "") -> str:
    """Quoted text with the characters the shell would otherwise expand (and `extra`) made plain."""
    return "".join("_" if ch in _EXPANDS or ch in extra else ch for ch in text)


def _mask_double(src: str, i: int, extra: str = "") -> tuple[int, str]:
    out: list[str] = []
    while i < len(src):
        c, nxt = src[i], src[i + 1 : i + 2]
        if c == "\\" and nxt:
            out.append(c + ("_" if nxt in _EXPANDS or nxt in extra else nxt))
            i += 2
        elif c == '"':
            return i + 1, "".join(out)
        elif (c == "$" and nxt == "(") or c == "`":
            j = _tick(src, i + 1) + 1 if c == "`" else _close(src, i + 2, False, ")", 0) + 1
            if j <= 0:
                return -1, ""
            out.append("\x01" + "_" * (j - i - 1))  # one word, whatever the command prints
            i = j
        elif c == "$":
            var = re.match(r"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})", src[i:])
            if var:  # a plain variable keeps its name, so one set in the line to a plain value can be let off
                out.append("\x01" + (var.group(1) or var.group(2)) + "\x02")
                i += var.end()
            else:
                out.append("\x01")
                i += 1
        else:
            out.append("_" if c in _EXPANDS or c in extra else c)
            i += 1
    return -1, ""


def _mask(src: str, extra: str = "") -> str | None:
    """The line as the reader sees it, with expansion marked: `$` where the shell expands and splits the result, \x01
    where double quotes keep it one word, and quoted `*?[]{}` made plain. Heredoc bodies are copied as they are.
    `extra`: characters also made plain inside quotes, heredoc bodies and comments (`<>`, to find real redirects)."""
    plain = str.maketrans({ch: "_" for ch in extra})
    out: list[str] = []
    pending: list[tuple[str, bool]] = []
    i, n, word = 0, len(src), False
    while i < n:
        c, nxt = src[i], src[i + 1 : i + 2]
        if c == "\\":
            out.append("\\\n" if nxt == "\n" else "\\" + ("_" if nxt in _EXPANDS else nxt))
            i, word = i + 2, word or nxt != "\n"
        elif c == "'" or (c == "$" and nxt == "'"):
            start = i + (1 if c == "'" else 2)
            j = start
            while j < n and src[j] != "'":
                j += 2 if c == "$" and src[j] == "\\" else 1
            if j >= n:
                return None
            out.append(src[i:start] + _blank(src[start:j], extra) + "'")
            i, word = j + 1, True
        elif c == '"' or (c == "$" and nxt == '"'):
            start = i + (1 if c == '"' else 2)
            j, body = _mask_double(src, start, extra)
            if j < 0:
                return None
            out.append(src[i:start] + body + '"')
            i, word = j, True
        elif (c == "$" and nxt == "(") or c == "`":
            j = _tick(src, i + 1) + 1 if c == "`" else _close(src, i + 2, False, ")", 0) + 1
            if j <= 0:
                return None
            out.append("$" + "_" * (j - i - 1))
            i, word = j, True
        elif src.startswith("<<", i) and not src.startswith("<<<", i):
            j = i + 2
            dash = src[j : j + 1] == "-"
            j += dash
            while j < n and src[j] in " \t":
                j += 1
            k = j
            while k < n and src[k] not in " \t\r\n;&|<>()":
                k += 1
            pending.append((src[j:k].replace("'", "").replace('"', "").replace("\\", ""), dash))
            out.append(src[i:k])
            i, word = k, False
        elif c == "#" and not word:
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(src[i:j].translate(plain))
            i = j
        elif c == "\n":
            out.append(c)
            i, word = i + 1, False
            for delim, dash in pending:
                while i < n:
                    j = src.find("\n", i)
                    j = n if j < 0 else j
                    line = src[i:j].rstrip("\r")
                    out.append(src[i : j + 1].translate(plain))
                    i = j + 1
                    if (line.lstrip("\t") if dash else line) == delim:
                        break
            pending = []
        else:
            out.append(c)
            i, word = i + 1, c not in " \t\r;&|()<>"
    return "".join(out)


def _expanded_option(command: str) -> bool:
    """Whether a program with judged options could be handed one the shell makes up. Unknown counts as yes."""
    masked = _mask(command)
    commands = _commands(masked, False, 0) if masked is not None else None
    if commands is None:
        return True
    # Variables the line itself sets to one plain word: `R=o/r; gh pr checks -R $R` can't make up an option.
    plain: set[str] = set()
    reset: set[str] = set()
    for words, _texts, _piped in commands:
        if words[:1] == ["for"] and words[2:3] == ["in"]:  # `for x in a b c`: plain if every item is
            items = words[3:]
            plain_items = items and all(re.fullmatch(_PLAIN_VALUE, w) and not w.startswith("-") for w in items)
            (plain if plain_items else reset).add(words[1])
            continue
        for w in words:
            m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)", w, re.S)
            if m and re.fullmatch(_PLAIN_VALUE, m.group(2)) and not m.group(2).startswith("-"):
                plain.add(m.group(1))
            elif m:
                reset.add(m.group(1))
            elif _NAME_RE.fullmatch(w):  # `read X`, `for X in`, `printf -v X`: set some other way
                reset.add(w)
    plain -= reset
    for words, _texts, _piped in commands:
        if plain:
            names = "|".join(sorted(plain))
            let_off = re.compile(rf"\$(?:{names}|\{{(?:{names})\}})(?![A-Za-z0-9_])|\x01(?:{names})\x02")
            words = [let_off.sub("", w) for w in words]
        words = [w.replace("\x02", "") for w in words]
        heads = {m.group(1) if (m := _BIN_RE.fullmatch(w) or _VENV_RE.fullmatch(w)) else w for w in words}
        if not heads & _OPTION_RULED and not any(re.fullmatch(r"python[0-9.]*", h) for h in heads):
            continue
        for k, w in enumerate(words):
            if not w or (_ASSIGN_RE.fullmatch(w) and "$" not in w):
                continue
            name = w.split("=", 1)[0]
            if (
                "$" in w  # expanded and split: may become several words, any of them an option
                or (w[0] in "{*?[" or (w[0] == "\x01" and (k == 0 or words[k - 1] not in _VALUED)))
                or (w[0] == "-" and re.search(r"[\x01*?\[{]", name))
                or (w[0] == "-" and _BRACE_RE.search(w))
            ):
                return True
    return False


# ---------------------------------------------------------------- writes that change what runs later

# Files and folders that decide what trusted programs do: git's own (`core.fsmonitor`, hooks), shell startup files, ssh,
# folders on PATH, virtual environments and the config of package managers. Writing one makes the next `git status` or
# shell run whatever was put there, so a command that writes to one is not local. Project files are not on this list:
# what a project's own scripts and tests do is the sandbox's to contain (GUARANTEES.md).
# Matched without regard to case: macOS and Windows file systems ignore it (`.GIT/config` is `.git/config`). A file
# named `HEAD` or `config` is a git repository's own wherever it is (`git -C r log` obeys `r/config`), and is often
# another tool's config too (`.kube/config`, `.aws/config`).
_PROTECTED_RE = re.compile(
    r"(?:^|/)\.git(?:/|$)|(?:^|/)\.gitconfig$|(?:^|/)\.config/(?:git|gh|fish)(?:/|$)|(?:^|/)\.ssh(?:/|$)"
    r"|(?:^|/)(?:HEAD|config)$"
    r"|(?:^|/)\.(?:bashrc|bash_profile|bash_login|bash_logout|bash_aliases|profile|zshrc|zshenv|zprofile|zlogin"
    r"|zlogout|inputrc|netrc|curlrc|wgetrc|npmrc|yarnrc|yarnrc\.yml|pypirc|tool-versions)$|(?:^|/)\.oh-my-zsh(?:/|$)"
    r"|(?:^|/)bunfig\.toml$|(?:^|/)\.cargo/config(?:\.toml)?$|(?:^|/)rust-toolchain(?:\.toml)?$"
    r"|(?:^|/)\.?mise(?:\.local)?\.toml$|(?:^|/)go/env$"
    r"|(?:^|/)pip\.conf$|(?:^|/)\.?venv(?:/|$)|(?:^|/)(?:site|dist)-packages(?:/|$)|\.pth$"
    r"|(?:^|/)(?:site|user)customize\.py$|(?:^|/)node_modules/\.bin(?:/|$)|(?:^|/)shims(?:/|$)"
    r"|(?:^|/)(?:usr/local|opt/homebrew|usr|\.local|\.cargo|go|\.npm-global|\.bun|\.deno|\.yarn|\.volta"
    r"|\.linuxbrew|\.nvm/versions/node/[^/]+)/s?bin(?:/|$)"
    r"|^/s?bin(?:/|$)|^/(?:Users|home)/[^/]+/s?bin(?:/|$)|^(?:~[^/]*|\$HOME|\$\{HOME\})/s?bin(?:/|$)",
    re.I,
)
# For a destination the shell works out (`> $F`): the line names something on that list.
_LOOSE_PROTECTED_RE = re.compile(
    r"git|ssh|\.\w*rc\b|\brc\b|profile|zsh|bash|bin\b|venv|bunfig|cargo|pip|packages|\.pth|customize|config|head"
    r"|hook|shim|toolchain|tool-versions|mise|alias|/env\b",
    re.I,
)
_WRITERS = frozenset("cp mv ln install tee touch mkdir".split(" "))
_ENTERS = frozenset(("cd", "pushd"))  # matter only when the line also writes: `cd .git/hooks && cat > pre-commit`
# Options that name a file a program writes (`sort -o`, `go build -o`, `git diff --output=`, `tsc --outFile`,
# `find -fprint`), wherever they appear: a value that isn't a protected file costs nothing.
_OUT_OPTIONS = frozenset(
    "--output --out --outfile --outdir --out-file --out-dir --output-file -fprint -fprint0 -fprintf -fls".split(" ")
)
_OUT_OPTION_RE = re.compile(r"--(?:output|out)[A-Za-z-]*=(.*)", re.I | re.S)
# Programs whose `-o FILE` (or `-oFILE`) is the file they write; elsewhere `-o` means something else (`grep -o`).
_DASH_O_WRITES = frozenset("sort go base64 tree git cargo tsc".split(" "))
# Programs whose plain arguments include the file they write: `uniq IN OUT`, `xxd [-r] IN OUT`.
_WRITES_ARGS = frozenset(("uniq", "xxd"))
# Variables whose value isn't the agent's to choose: a write under one is judged by the rest of its path.
_ENV_DIRS = {"TMPDIR": "tmp", "TMP": "tmp", "TEMP": "tmp", "RUNNER_TEMP": "tmp", "PWD": ".", "HOME": "~"}
_OUT_RE = re.compile(r">{1,2}[|&]?[ \t]*([^ \t\r\n;|&()<>]+)")
_WRITES_RE = re.compile(r"\bopen[ \t]*\(|write_text|write_bytes|\.touch|\.mkdir|\.rename|\.replace|copy|move")


def protected_path(path: str) -> bool:
    """Whether writing this file or folder changes what trusted programs run (see _PROTECTED_RE)."""
    p = re.sub(r"[\"'\\]", "", path)
    if p.startswith("file://"):
        p = p[7:]
    if re.match(r"(?:~[^/]*|\$HOME|\$\{HOME\})/", p) and not re.match(
        r"^(?:~[^/]*|\$HOME|\$\{HOME\})/s?bin(?:/|$)", p, re.I
    ):
        p = p.split("/", 1)[1]
    while p.startswith("./"):
        p = p[2:]
    return bool(_PROTECTED_RE.search(p))


# A patch names its files in its text (Codex apply_patch, unified diffs), to the end of the line (names have spaces).
PATCH_PATH_RE = re.compile(
    r"^(?:\*\*\* (?:Add|Update|Delete) File:|\*\*\* Move to:|\+\+\+ (?:b/)?|--- (?:a/)?)[ \t]*([^\t\r\n]*[^\t\r\n ])",
    re.M,
)
# Argument names that hold a file or folder; under another name, a value counts only if it looks like a path.
_PATH_KEY_RE = re.compile(r"path|file|dest|target|dir|folder|uri|url|location|output|^out$|^new|^to$|^name$", re.I)


def protected_write_in(value: object, key: str = "") -> bool:
    """Whether a file tool's arguments name a protected file: in any field, nested or JSON-encoded, and in a patch."""
    if isinstance(value, dict):
        return any(protected_write_in(v, str(k)) for k, v in value.items())
    if isinstance(value, list):
        return any(protected_write_in(v, key) for v in value)
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    if text[:1] in "{[":
        try:
            return protected_write_in(json.loads(text), key)
        except ValueError:
            pass
    if "\n" in text or PATCH_PATH_RE.match(text):
        return any(protected_path(m) for m in PATCH_PATH_RE.findall(text))
    if _PATH_KEY_RE.search(key) or (not re.search(r"\s", text) and re.match(r"[./~]|file://|[^:]*/", text)):
        return protected_path(text)
    return False


def _set_paths(commands: list) -> dict[str, str]:
    """Variables the line sets once, to one written-out word, and sets in no other way: their value is known."""
    values: dict[str, set[str]] = {}
    other: set[str] = set()
    for words, _texts, _piped in commands:
        for w in words:
            m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", w, re.S)
            if m and re.fullmatch(_PLAIN_VALUE, m.group(2)):
                values.setdefault(m.group(1), set()).add(m.group(2))
            elif m or re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\+=.*", w, re.S):
                other.add(w.split("=", 1)[0].rstrip("+"))
            elif _NAME_RE.fullmatch(w):  # `read X`, `for X in`, `printf -v X`
                other.add(w)
    return {name: next(iter(v)) for name, v in values.items() if len(v) == 1 and name not in other}


def _braces(path: str) -> list[str]:
    """`{a,b}` as the shell expands it (unnested, at most 64 results); a `{x..y}` range of letters stays as written."""
    out: list[str] = []
    todo = [path]
    while todo and len(out) < 64:
        p = todo.pop()
        m = re.search(r"\{([^{}]*,[^{}]*)\}", p) or re.search(r"\{([0-9]+)\.\.[0-9]+\}", p)
        if m is None:
            out.append(p)
        else:
            todo += [p[: m.start()] + alt + p[m.end() :] for alt in m.group(1).split(",")]
    return out + todo


def _dangerous_target(path: str, known: dict[str, str] | None = None) -> bool:
    """A write to a protected file, or to one the shell works out (a glob, a substitution, a variable the line doesn't
    set to a written-out word): `.g[i]t/config` and `"$(printf .g; printf it)"/hooks` are `.git`'s. `known`: variables
    whose value is written out in the line, put in first."""
    values = {**_ENV_DIRS, **(known or {})}
    names = "|".join(map(re.escape, sorted(values)))
    path = re.sub(
        rf"\$(?:({names})|\{{({names})\}})(?![A-Za-z0-9_])|\x01({names})\x02",
        lambda m: values[m.group(1) or m.group(2) or m.group(3)],
        path,
    )
    for p in _braces(path):
        if re.search(r"[$`*?\[{\x01]", p) or protected_path(p):
            return True
    return False


def _joined(folder: str, path: str) -> str:
    """`path` as seen from `folder`; an absolute or home path stays itself."""
    if re.match(r"[/~]|\$HOME\b|\$\{HOME\}", path):
        return path
    return folder.rstrip("/") + "/" + path


def _head(words: list[str]) -> tuple[str, list[str]]:
    """A command's program and arguments as _judge reads them: past assignments, `time`, `nohup`, `timeout 5` and a
    `/bin/` or virtual-environment path."""
    i = 0
    while i < len(words) and (_ASSIGN_RE.fullmatch(words[i]) or words[i] in _RESERVED):
        i += 1
    words = words[i:]
    while words:
        m = _BIN_RE.fullmatch(words[0]) or _VENV_RE.fullmatch(words[0])
        head = m.group(1) if m else words[0]
        if head in ("time", "nohup"):
            words = words[1:]
        elif head == "timeout" and len(words) > 1:
            words = words[2:]
        else:
            return head, words[1:]
    return "", []


def _out_targets(head: str, args: list[str]) -> list[str]:
    """The files a command's options or arguments say it writes."""
    out: list[str] = []
    for i, a in enumerate(args):
        if a.lower() in _OUT_OPTIONS or (a == "-o" and head in _DASH_O_WRITES):
            out += args[i + 1 : i + 2]
        elif m := _OUT_OPTION_RE.fullmatch(a):
            out.append(m.group(1))
        elif head in _DASH_O_WRITES and a.startswith("-o") and len(a) > 2:
            out.append(a[2:])
    if head in _WRITES_ARGS:
        out += [a for a in args if not a.startswith("-")]
    return out


def _protected_in(code: str) -> bool:
    """Whether inline code that writes files names a protected one (or builds a name)."""
    return bool(_WRITES_RE.search(code)) and bool(_LOOSE_PROTECTED_RE.search(code))


def _writes_protected(command: str, commands: list) -> bool:
    # Redirects as the shell sees them: not a `>` inside quotes, a heredoc or a comment.
    text = _mask(command, "<>")
    text = command if text is None else text
    targets = [t for t in _OUT_RE.findall(text) if t != "/dev/null" and not t.isdigit() and t != "-"]
    known = _set_paths(commands)
    writes = bool(targets)
    # The folders the line enters, each as reached from the one before: `cd ~/.config && cd git && printf x > config`.
    entered: list[str] = []
    for words, _texts, _piped in commands:
        head, args = _head(words)
        if head == "sed" and any(re.fullmatch(r"-[nErsuz]*i.*|--in-place.*", a) for a in args):
            head = "cp"
        if head in _ENTERS:
            for a in args:
                if a and not a.startswith("-"):
                    entered.append(_joined(entered[-1], a) if entered else a)
            continue
        found = _out_targets(head, args)
        if head == "git" and (sub := [a for a in args if not a.startswith("-")])[:1] in (["mv"], ["worktree"]):
            found += sub[1:]
        if head in _WRITERS:
            plain = [a for a in args if not a.startswith("-")]
            for i, a in enumerate(args):
                if a.startswith("--"):
                    found += a.split("=", 1)[1:]
                elif a.startswith("-"):
                    found.append(a[2:])  # `cp -t.git/hooks f`: the value of an attached short option
                    if a == "-t":
                        found += args[i + 1 : i + 2]
            if head in ("cp", "mv", "ln", "install") and plain:
                # The destination is written; a source only matters by name (`mv .git/config x`), not by its glob.
                found.append(plain[-1])
                if any(protected_path(p) for a in plain[:-1] for p in _braces(a)):
                    return True
            else:
                found += plain
        found = [t for t in found if t and not t.startswith("-")]
        writes = writes or bool(found) or head in _WRITERS or bool(re.fullmatch(r"python[0-9.]*", head))
        targets += found
    for t in targets:
        if _dangerous_target(t, known) or any(_dangerous_target(_joined(e, t), known) for e in entered):
            return True
    return writes and any(_dangerous_target(e, known) for e in entered)


def _sed_script(script: str) -> bool:
    """Whether a sed script only prints, deletes and substitutes (no `e`, which runs a command, and no file access)."""
    i, n = 0, len(script)
    while i < n:
        c = script[i]
        if c in " \t\n;{}!,$+~0123456789":
            i += 1
        elif c in "/\\":
            stop = "/"
            if c == "\\":
                i += 1
                stop = script[i : i + 1]
                if not stop:
                    return False
            i = _sed_part(script, i + 1, stop)
            if i < 0:
                return False
            while i < n and script[i] in "IM":
                i += 1
        elif c in "pdqQDNPnhHgGxl=":
            i += 1
        elif c in "sy":
            stop = script[i + 1 : i + 2]
            if not stop or stop in "\\\n":
                return False
            i = _sed_part(script, i + 2, stop)
            i = _sed_part(script, i, stop) if i >= 0 else -1
            if i < 0:
                return False
            while i < n and script[i] in "gpiIm0123456789":
                i += 1
            if i < n and script[i] not in " \t\n;}":
                return False
        else:
            return False
    return True


def _sed_part(script: str, i: int, stop: str) -> int:
    """The index after the next unescaped `stop`, or -1. A `[…]` that holds `stop` isn't read, so it is refused."""
    while i < len(script):
        if script[i] == "\\":
            i += 2
        elif script[i] == "[":
            j = i + 1
            j += script[j : j + 1] == "^"
            j += script[j : j + 1] == "]"
            while j < len(script) and script[j] != "]":
                k = script.find(script[j + 1] + "]", j + 2) if re.match(r"\[[:.=]", script[j : j + 2]) else -1
                j = k + 2 if k >= 0 else j + 1
            if stop in script[i + 1 : j]:
                return -1
            i = j + 1
        elif script[i] == stop:
            return i + 1
        else:
            i += 1
    return -1


def _sed(args: list[str]) -> bool:
    scripts: list[str] = []
    files = 0
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "--expression"):
            scripts.append(args[i + 1] if i + 1 < len(args) else "e")
            i += 2
            continue
        if a.startswith("--expression="):
            scripts.append(a.partition("=")[2])
        elif re.fullmatch(r"-[nErsuz]+|--quiet|--silent|--regexp-extended|--posix", a) or re.fullmatch(
            r"-[nEr]*i(?:\.[A-Za-z0-9]+)?|--in-place", a
        ):
            pass
        elif a.startswith("-"):
            return False
        elif a:
            files += 1
            if files == 1 and not scripts:
                scripts.append(a)
        i += 1
    # `$` is the last line; `$name` would be a variable whose text isn't known here.
    return bool(scripts) and all(
        _sed_script(s) and not re.search(r"\$[A-Za-z_{(]", _SED_LAST_RE.sub("", s)) for s in scripts
    )


def _awk(args: list[str]) -> bool:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] in ("-F", "-v"):
            i += 2
        elif re.match(r"-[Fv].", args[i]):
            i += 1
        else:
            return False
    program = args[i].replace("||", "") if i < len(args) else "|"
    if re.search(r"printf?\b[^;{}]*>", program):  # `print > "file"` writes one
        return False
    return not re.search(r"\||@|system|getline|inet|\$(?!NF(?![A-Za-z0-9_]))\{?[A-Za-z_]", program)


def _remote_args(args: list[str]) -> bool:
    """A fetch from a remote this repository already has: no address, no helper program."""
    names = 0
    for a in args:
        if a.startswith("-"):
            if a not in _GIT_REMOTE_OPTIONS and not re.fullmatch(r"--depth=[0-9]+", a):
                return False
        else:
            names += 1
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*" if names == 1 else r"\+?[A-Za-z0-9][A-Za-z0-9_./*:-]*", a):
                return False
    return True


def _git(args: list[str]) -> bool:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-C":
            i += 2
        elif args[i] in ("--no-pager", "-P", "--version"):
            i += 1
        elif args[i] == "-c" and re.fullmatch(
            r"(user\.(name|email)|color\.[a-z]+)=[^\0]*", "".join(args[i + 1 : i + 2])
        ):
            i += 2
        else:
            return False
    if i >= len(args):
        return "--version" in args
    sub, rest = args[i], args[i + 1 :]
    if sub not in _GIT:
        return False
    if sub in ("fetch", "pull", "ls-remote"):
        return _remote_args(rest)
    if sub == "config":
        return rest[:1] != [] and rest[0] in ("--get", "--get-all", "--get-regexp", "--list", "-l")
    if sub == "remote":
        return rest in ([], ["-v"], ["show"]) or rest[:1] == ["get-url"]
    if sub == "submodule":
        return rest[:1] in ([], ["status"], ["summary"])
    if sub == "worktree":
        return rest[:1] in (["list"], ["add"])
    if sub == "init":  # a bare repository's hooks and config would be obeyed wherever it is
        return not any(a.startswith(("--te", "--ba", "--se")) for a in rest)
    if sub == "rebase":  # `-x cmd`, also bundled: `-rx cmd`
        return not any(re.match(r"-[A-Za-z]*x|--ex", a) for a in rest)
    if sub == "grep":
        return not any(re.match(r"-[A-Za-z]*O|--op", a) for a in rest)
    return True


def _gh(args: list[str]) -> bool:
    """`gh` commands that only read from GitHub."""
    if any(a.startswith("--hostname") or ("://" in a and not a.startswith("https://github.com/")) for a in args):
        return False
    for i, a in enumerate(args):  # `-R host/owner/name` names another server
        repo = re.fullmatch(r"(?:-R|--repo=)([^\0]+)", a)
        if repo or a in ("-R", "--repo"):
            name = repo.group(1) if repo else "".join(args[i + 1 : i + 2])
            if not re.fullmatch(r"=?(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|\$[A-Za-z0-9_]+|\$\{[A-Za-z0-9_]+\})", name):
                return False
    if args[:1] == ["api"]:
        paths, i = [], 1
        while i < len(args):
            if args[i] in _GH_API_VALUED or args[i : i + 2] in (["-X", "GET"], ["--method", "GET"]):
                i += 2
            elif args[i] in _GH_API_FLAGS or args[i].startswith(("--jq=", "--template=", "--cache=")):
                i += 1
            elif args[i].startswith("-"):
                return False
            else:
                paths.append(args[i])
                i += 1
        return (
            len(paths) == 1
            and bool(re.fullmatch(r"/?[A-Za-z0-9{][^:$`]*|repos/[^:`(]*", paths[0]))
            and paths[0] != "graphql"
        )
    # `HOST/OWNER/REPO` names a server other than GitHub.
    if any(not a.startswith(("-", "https://github.com/")) and a.count("/") >= 2 for a in args):
        return False
    return len(args) >= 2 and args[0] in _GH and args[1] in _GH[args[0]]


def _python(args: list[str], texts: list[str], verbatim: bool) -> bool:
    i = 0
    while i < len(args) and re.fullmatch(r"-[IuBsEq]+", args[i]):
        i += 1
    if len(args) > i + 1 and re.fullmatch(r"-[IuBsEq]*c", args[i]):
        return only_edits_files(args[i + 1], False) and not _protected_in(args[i + 1])
    if args[i : i + 1] in ([], ["-"]):  # the script is the heredoc; piped in, it can't be seen
        return len(texts) == 1 and only_edits_files(texts[0], verbatim) and not _protected_in(texts[0])
    if args[i:] in (["--version"], ["-V"]):
        return True
    if args[i : i + 1] != ["-m"] or args[i + 1 : i + 2] == [] or args[i + 1] not in _PY_MODULES:
        return False
    module, rest = args[i + 1], args[i + 2 :]
    return _tool_args(module, rest) and not (module in ("pytest", "unittest") and _outside(rest))


def _outside(args: list[str]) -> bool:
    """Whether a file or folder named here (not an option) is outside the working directory."""
    return any(not a.startswith("-") and _OUTSIDE_RE.search(a) for a in args)


def _tool_args(head: str, args: list[str]) -> bool:
    """Options of a test runner or checker that run or load another program, refused wherever the tool is run from."""
    if head == "pytest":  # `-p no:cacheprovider` turns a plugin off; any other `-p` loads one
        for i, a in enumerate(args):
            turns_off = a.startswith("-pno:") or (
                a == "-p" and args[i + 1 : i + 2] != [] and args[i + 1].startswith("no:")
            )
            if a.startswith("-p") and not turns_off:
                return False
    if head in _RUNS_OTHER and any(a.startswith(_RUNS_OTHER[head]) for a in args):
        return False
    for i, a in enumerate(args):
        if head in _LOADS_FILE and a.startswith(_LOADS_FILE[head]):
            if "=" in a:
                value = a.split("=", 1)[1]
            elif a.startswith("--") or len(a) == 2:
                value = args[i + 1] if i + 1 < len(args) else ""
            else:
                value = a[2:]
            if not value or value.startswith("-") or _OUTSIDE_RE.search(value) or re.search(r"[$`]", value):
                return False
    return True


def _names_ok(words: list[str]) -> bool:
    """Whether every variable these words set or read into is one that can't change what runs."""
    for w in words:
        m = _ASSIGN_RE.fullmatch(w)
        name = m.group(1) if m else w
        if not w.startswith("-") and (not _NAME_RE.fullmatch(name) or _risky_var(name)):
            return False
    return True


def _judge(words: list[str], texts: list[str], verbatim: bool) -> str | None:
    """'local', 'read' (only reads, but from GitHub), or None when the command isn't recognised."""
    while True:  # a loop, not recursion: `time time … time cmd` is as long as the line allows
        i = 0
        while i < len(words):
            m = _ASSIGN_RE.fullmatch(words[i])
            if m:
                if _risky_var(m.group(1)):
                    return None
            elif words[i] not in _RESERVED:
                break
            i += 1
        words = words[i:]
        if not words or (words[0] in _ENDS and len(words) == 1):
            return "local"
        head, args = words[0], words[1:]
        if head == "for":  # an option in the list would reach a command as `$x`
            return "local" if args and _names_ok(args[:1]) and not any(a.startswith("-") for a in args) else None
        if head == "set":  # `set -e -o pipefail`, not `set -- --pre=…`, which `$1` would pass on
            ok = all(re.fullmatch(r"[-+][A-Za-z]+|pipefail|errexit|nounset|xtrace", a) for a in args)
            return "local" if ok else None
        m = _BIN_RE.fullmatch(head) or _VENV_RE.fullmatch(head)
        if m:
            head = m.group(1)
        if head in ("time", "nohup"):
            if args[:1] and args[0].startswith("-"):
                return None
            words = args
        elif head == "timeout":
            if not (args and re.fullmatch(r"[0-9.]+[smhd]?", args[0])):
                return None
            words = args[1:]
        else:
            break
    if head == "command":
        return "local" if args[:1] in (["-v"], ["-V"]) else None
    if head == "xargs":
        while args and re.fullmatch(r"-0|-r|-[nPL][0-9]*", args[0]):
            args = args[2:] if re.fullmatch(r"-[nPL]", args[0]) else args[1:]
        return "local" if args and args[0] in _XARGS else None
    if not _tool_args(head, args) or (head in _RUNS_FILES and _outside(args)):
        return None
    # An array index in a variable's name or value is run when bash evaluates it (`declare -a 'a=([$(cmd)]=1)'`).
    if head in _NAMED or head in ("printf", "test", "[", "[[", "unset", "shift", "return", "seq"):
        if any("[" in a and ("$(" in a or "`" in a) for a in args):
            return None
    if head == "gh":
        return "read" if _gh(args) else None
    if head in _PLAIN or head in ("rg", "sort", "find", "prettier"):
        ok = True
    elif head == "make":
        ok = _names_ok([a for a in args if "=" in a]) and all(
            re.fullmatch(r"[A-Za-z0-9_.=/-]*", a) and not re.match(r"-[A-Za-z]*[fIE]", a) for a in args
        )
    elif head in _RUNNERS:
        ok = bool(args) and args[0] in _RUNNERS[head] and not (args[0] == "test" and _outside(args[1:]))
    elif head == "printf":
        ok = args[:1] != ["-v"] or _names_ok(args[1:2])
    elif head in _NAMED:
        ok = _names_ok(args)
    elif head in ("source", "."):
        ok = len(args) == 1 and bool(_ACTIVATE_RE.fullmatch(args[0]))
    elif head == "git":
        ok = _git(args)
    elif head == "sed":
        ok = _sed(args)
    elif head == "awk":
        ok = _awk(args)
    elif re.fullmatch(r"python[0-9.]*", head):
        ok = _python(args, texts, verbatim)
    elif head == "node":
        ok = args[:1] in (["--check"], ["--version"]) or (
            args[:1] == ["--test"]
            and all(_NODE_TEST_RE.fullmatch(a) if a.startswith("-") else not _OUTSIDE_RE.search(a) for a in args[1:])
        )
    else:
        ok = False
    return "local" if ok else None


# A longer command line isn't read: it waits for a person (the gateway's limit too).
SHELL_MAX_LEN = 64 << 10


@functools.lru_cache(maxsize=64)  # one tool call asks several times about the same line
def judge_local(command: str) -> str | None:
    """'local' when every command is ordinary local work, 'read' when some only read from GitHub, else None."""
    if len(command) > SHELL_MAX_LEN:
        return None
    if _hidden_socket(command):
        return None
    # An array index is run when bash evaluates it (`[[ 'a[$(cmd)]' -eq 0 ]]`), even from inside quotes.
    if _array_runs(command):
        return None
    # An option kept in a variable (`X=--pre=…; rg $X`, or `X="a --pre=…"`, which the shell splits) can't be judged.
    if _OPTION_IN_VAR_RE.search(command) or (_SPLIT_OPTION_RE.search(command) and _TAKES_VAR_RE.search(command)):
        return None
    commands = _commands(command, False, 0)
    if not commands or any("\0" in w for words, texts, _piped in commands for w in words + texts):
        return None  # `$'…'` can spell a character by its code, which the reader marks but doesn't decode
    # A heredoc with a quoted end word reaches the command unchanged. One whose line also has another input (`< file`)
    # can't be judged by its text: the command may read the other one.
    verbatim = not re.search(r"<<(?!-?[ \t]*['\"\\])", command)
    if any(re.search(r"<<(?:[^\n]*<|[^\n]*\\\r?$)", line) for line in command.split("\n")):
        commands = [(words, [], piped) for words, _texts, piped in commands]
    # `sed "$p"` prints the last line, unless the command also sets a variable called p.
    if (
        "sed" in command
        and re.search(r"(?:^|[^A-Za-z0-9_-])[pdqQ](?:=|[ \t]+in\b|[ \t]*(?:$|[;<\n]))", command)
        and re.search(r"\$[pdqQ]", command)
    ):
        return None
    if _expanded_option(command) or _writes_protected(command, commands):
        return None
    found = "local"
    for words, texts, _piped in commands:
        verdict = _judge(words, texts, verbatim)
        if verdict is None:
            return None
        if verdict == "read":
            found = "read"
    return found
