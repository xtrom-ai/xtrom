"""Shell commands that only do ordinary local development work.

After untrusted input a shell command runs without asking only when every command in it is on this list. The line is
read the way a shell reads it (destructive.py's reader), so quoted text is not mistaken for a command and a command
hidden by quotes, substitutions or wrappers is still judged. Anything not recognised, or not readable, is not local.
Mirrors src/local/known-local.ts rule for rule; shared cases in xtrom-engine/known_local_cases.json.
"""

from __future__ import annotations

import contextvars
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
        "cherry-pick submodule check-ignore symbolic-ref count-objects diff-tree show-ref fetch pull ls-remote "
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


def _mask_double(src: str, i: int, extra: str = "", aligned: bool = False) -> tuple[int, str]:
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
            if aligned:  # every character where it was: `$name` and `${name}` differ in length
                out.append("\x01" + "v" * (var.end() - 1) if var else "\x01")
                i += var.end() if var else 1
            elif var:  # a plain variable keeps its name, so one set in the line to a plain value can be let off
                out.append("\x01" + (var.group(1) or var.group(2)) + "\x02")
                i += var.end()
            else:
                out.append("\x01")
                i += 1
        else:
            out.append("_" if c in _EXPANDS or c in extra else c)
            i += 1
    return -1, ""


def _mask(src: str, extra: str = "", aligned: bool = False) -> str | None:
    """The line as the reader sees it, with expansion marked: `$` where the shell expands and splits the result, \x01
    where double quotes keep it one word, and quoted `*?[]{}` made plain. Heredoc bodies are copied as they are.
    `extra`: characters also made plain inside quotes, heredoc bodies and comments (`<>`, to find real redirects).
    `aligned`: every character stays where it is in `src`, so a position in one is the same in the other."""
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
            j, body = _mask_double(src, start, extra, aligned)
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
# named `HEAD` makes a folder a git repository (`git -C r log` obeys `r/config`), so writing one is protected anywhere.
_PROTECTED_RE = re.compile(
    r"(?:^|/)\.git(?:/|$)|(?:^|/)\.gitconfig$|(?:^|/)\.config/(?:git|gh|fish|systemd|autostart|nvim|uv|pnpm)(?:/|$)"
    r"|(?:^|/)\.ssh(?:/|$)|(?:^|/)HEAD$|(?:^|/)\.(?:aws|kube)/(?:config|credentials)$|(?:^|/)\.docker/config\.json$"
    r"|(?:^|/)\.(?:bashrc|bash_profile|bash_login|bash_logout|bash_aliases|profile|zshrc|zshenv|zprofile|zlogin"
    r"|zlogout|inputrc|netrc|curlrc|wgetrc|npmrc|yarnrc|yarnrc\.yml|pypirc|tool-versions|condarc|gemrc|terraformrc"
    r"|vimrc|gvimrc|exrc|emacs)$|(?:^|/)\.(?:oh-my-zsh|vim|emacs\.d)(?:/|$)|(?:^|/)Library/Launch(?:Agents|Daemons)(?:/|$)"
    r"|(?:^|/)\.gradle/init\.d(?:/|$)|(?:^|/)\.gradle/init\.gradle(?:\.kts)?$|(?:^|/)uv\.toml$"
    r"|(?:^|/)\.claude/(?:settings(?:\.local)?\.json|hooks|commands|agents|skills|plugins)(?:/|$)|(?:^|/)\.mcp\.json$"
    r"|(?:^|/)\.claude\.json$|(?:^|/)\.(?:husky|githooks)(?:/|$)|(?:^|/)\.?lefthook(?:-local)?\.ya?ml$"
    r"|(?:^|/)\.pre-commit-config\.ya?ml$"
    r"|(?:^|/)\.(?:codex|gemini|cursor|windsurf|codeium)/(?:config\.toml|settings\.json|mcp\.json|hooks(?:\.json)?)(?:/|$)"
    r"|(?:^|/)\.vscode/(?:settings|tasks|launch|extensions)\.json$|(?:^|/)\.envrc$"
    r"|(?:^|/)bunfig\.toml$|(?:^|/)\.cargo/config(?:\.toml)?$|(?:^|/)rust-toolchain(?:\.toml)?$"
    r"|(?:^|/)\.?mise(?:\.local)?\.toml$|(?:^|/)go/env$"
    r"|(?:^|/)pip\.conf$|(?:^|/)\.?venv(?:/|$)|(?:^|/)(?:site|dist)-packages(?:/|$)"
    r"|(?:^|/)(?:site|user)customize\.py$|(?:^|/)node_modules/\.bin(?:/|$)|(?:^|/)shims(?:/|$)"
    r"|(?:^|/)(?:usr/local|opt/homebrew|usr|\.local|\.cargo|go|\.npm-global|\.bun|\.deno|\.yarn|\.volta"
    r"|\.linuxbrew|\.nvm/versions/node/[^/]+)/s?bin(?:/|$)"
    r"|^/s?bin(?:/|$)|^/(?:Users|home)/[^/]+/s?bin(?:/|$)|^(?:~[^/]*|\$HOME|\$\{HOME\})/s?bin(?:/|$)",
    re.I | re.A,
)
# Inline code that builds a file name: the code names something on that list.
_LOOSE_PROTECTED_RE = re.compile(
    r"git|ssh|\.[A-Za-z0-9_]*rc\b|\brc\b|profile|zsh|bash|bin\b|venv|bunfig|cargo|pip|packages|\.pth|customize|config|head"
    r"|hook|husky|claude|pre-commit|shim|toolchain|tool-versions|mise|alias|/env\b|launch|systemd|autostart|vim|emacs"
    r"|gradle|docker",
    re.I | re.A,
)
# Names that are protected only inside a particular folder (`~/.config` + `fish`, `node_modules` + `.bin`): what
# copying or moving a folder's contents into that folder can create. Names protected anywhere are checked when made.
_CHILD_NAMES = (
    "git gh fish systemd autostart nvim uv pnpm .bin bin sbin shims LaunchAgents LaunchDaemons init.d init.gradle "
    "config config.toml credentials config.json env site-packages dist-packages hooks settings.json "
    "settings.local.json tasks.json launch.json extensions.json mcp.json commands agents skills plugins"
).split(" ")
# `judge_local(command, ANYWHERE)`: no folder is outside the project (only the protected files count).
ANYWHERE = "*"
_WRITERS = frozenset("cp mv ln install tee touch mkdir".split(" "))
_ENTERS = frozenset(("cd", "pushd", "popd"))  # where the line's later relative writes land
# Programs that can write a file through an option or an argument (the rest of the local programs only read): their
# options that name a file, a folder or a report are write targets (`--junitxml=`, `--outputFile f`, `-coverprofile`).
_WRITE_CAPABLE = frozenset(
    (
        "tsc eslint ruff mypy black pytest jest vitest gofmt gitleaks shellcheck actionlint go cargo npm pnpm yarn bun "
        "make prettier git sort tree base64 xxd uniq mktemp node tee cp mv ln install mkdir touch sed"
    ).split(" ")
)
_OUT_NAME_RE = re.compile(
    r"-?-[A-Za-z0-9.-]*(?:out|report|junit|xml|cache|log-?file|dump|save|write|dest|target|basetemp|profile|trace|file"
    r"|dir|path|prefix)[A-Za-z0-9.-]*",
    re.I,
)
# `--cov-report=xml:PATH`: a report type, then the file (not `C:\…`, one letter).
_TYPED_VALUE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]+:(.+)", re.S)
_FIND_WRITES = frozenset(("-fprint", "-fprint0", "-fprintf", "-fls"))
# Options with those words that take a setting, not a file (`--output-format json`, `--report-level 2`).
_NOT_A_FILE_RE = re.compile(
    r"format|level|style|mode|type|kind|colou?r|encoding|limit|max|min|only|size|count|name$", re.I
)
# Programs whose single-dash words are long options (`go test -coverprofile=c.out`).
_SINGLE_DASH_LONG = frozenset(("go", "gitleaks", "actionlint", "gofmt"))
# Programs whose `-o FILE` (or `-oFILE`) is the file they write; elsewhere `-o` means something else (`grep -o`).
_DASH_O_WRITES = frozenset("sort go base64 tree git cargo tsc eslint ruff".split(" "))
# Programs whose plain arguments include the file they write: `uniq IN OUT`, `xxd [-r] IN OUT`, `mktemp TEMPLATE`.
_WRITES_ARGS = frozenset(("uniq", "xxd", "mktemp"))
# Variables whose value isn't the agent's to choose: a write under one is judged by the rest of its path.
_ENV_DIRS = {"TMPDIR": "/tmp", "TMP": "/tmp", "TEMP": "/tmp", "RUNNER_TEMP": "/tmp", "PWD": ".", "HOME": "~"}  # noqa: S108
# Where a write is not the project's and still harmless: temp folders, and the terminal.
_TEMP_RE = re.compile(r"/(?:private/)?(?:tmp|var/tmp|var/folders)(?:/|$)|/dev/(?:null|stdout|stderr|tty|fd/[0-9]+)$")
_OUT_RE = re.compile(r">{1,2}[|&]?[ \t]*([^ \t\r\n;|&()<>]+)")
_WRITES_RE = re.compile(
    r"\bopen[ \t]*\(|write_text|write_bytes|\.touch|\.mkdir|\.rename|\.replace|copy|move|symlink", re.A
)


# Characters a file system ignores in a name (HFS+: zero-width and direction marks, `.g\u200cit` is `.git`) or folds to
# ASCII where it ignores case (`ſ` is `s`, `ı` is `i`, the Kelvin sign is `k`), and fullwidth letters, which Windows
# maps to ASCII: git's own checks for `.git`. Other letters (`/Users/José`) name other files, and are judged as such.
_FOLDS_RE = re.compile(
    "[\u00ad\u034f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u017f\u0130\u0131\u212a\u212b\uff01-\uff5e]"
)


def _win_name(part: str) -> str:
    while True:
        cut = re.sub(r"::?\$[A-Za-z_]*$|[. ]+$", "", part)
        if cut == part:
            return part
        part = cut


def protected_path(path: str, file_tool: bool = False) -> bool:
    """Whether writing this file or folder changes what trusted programs run (see _PROTECTED_RE). `file_tool`: the path
    comes from a file tool, not a shell word, so a backslash separates folders (Windows) instead of escaping."""
    p = path.replace("\\", "/") if file_tool or re.match(r"[A-Za-z]:\\", path) else re.sub(r"[\"'\\]", "", path)
    if p.startswith("file://"):
        p = p[7:]
    # Windows reads `.git.`, `.git ` and `.git::$INDEX_ALLOCATION` as `.git`, and `GIT~1` is a short name for it. A
    # name with a character the file system ignores or folds to ASCII (see _FOLDS_RE) counts as protected.
    p = "/".join(part if part in (".", "..") else _win_name(part) for part in p.split("/"))
    if re.search(r"(?:^|/)[^/]*~[0-9]+(?:/|$)", p) or _FOLDS_RE.search(p):
        return True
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
# Argument names that hold a file or folder; under another name, a value counts only if it looks like a path, and
# never under a name for text (Edit's `new_string` may well read `.venv/`).
_TEXT_KEY_RE = re.compile(r"string|content|text|body|message|code|data|source|description|comment|query", re.I)
_PATH_KEY_RE = re.compile(
    r"path|file|dest|target|dir|folder|uri|url|location|output|^out$|^new$|^new_?(?:name|location)$|^to$|^name$", re.I
)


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
        return any(protected_path(m, True) for m in PATCH_PATH_RE.findall(text))
    if _TEXT_KEY_RE.search(key) and not _PATH_KEY_RE.search(key):
        return False
    if _PATH_KEY_RE.search(key) or (
        not re.search(r"[ \t\r\n\f\v]", text) and re.match(r"[./~\\]|file://|[A-Za-z]:\\|[^:]*/", text)
    ):
        return protected_path(text, True)
    return False


_START: contextvars.ContextVar[str] = contextvars.ContextVar("xtrom_judge_start", default="")


def _set_paths(command: str, commands: list) -> tuple[dict[str, str], set[str]]:
    """Variables the line sets once, to one written-out word, as a command of its own (not `F=a cmd`, not inside
    `( )`), before any use, and sets in no other way: their value is known."""
    values: dict[str, set[str]] = {}
    other: set[str] = set()
    for words, _texts, _piped in commands:
        pure = all(_ASSIGN_RE.fullmatch(w) for w in words)
        for w in words:
            m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", w, re.S)
            if m and pure and re.fullmatch(_PLAIN_VALUE, m.group(2)):
                values.setdefault(m.group(1), set()).add(m.group(2))
            elif m or re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\+=.*", w, re.S):
                other.add(w.split("=", 1)[0].rstrip("+"))
            elif _NAME_RE.fullmatch(w):  # `read X`, `for X in`, `printf -v X`
                other.add(w)
    known: dict[str, str] = {}
    # An assignment counts only where the shell reads one: not `';F='` in quotes (their `=` is made plain here).
    bare = _mask(command, "=", True)
    for name, v in values.items():
        if len(v) != 1 or name in other:
            other.add(name)
            continue
        assigned = re.search(rf"(?:^|[;&|\n]|&&|\|\|)[ \t]*{name}=", bare) if bare is not None else None
        used = re.search(rf"\$(?:{name}|\{{{name}\}})(?![A-Za-z0-9_])", command)
        if assigned and (used is None or used.start() > assigned.start()):
            known[name] = next(iter(v))
        else:
            other.add(name)
    return known, other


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


def _put_known(path: str, known: dict[str, str], reset: set[str] | frozenset[str] = frozenset()) -> str:
    values = {**{k: v for k, v in _ENV_DIRS.items() if k not in reset}, **known}
    if not values:
        return path
    names = "|".join(map(re.escape, sorted(values)))
    return re.sub(
        rf"\$(?:({names})|\{{({names})\}})(?![A-Za-z0-9_])|\x01({names})\x02",
        lambda m: values[m.group(1) or m.group(2) or m.group(3)],
        path,
    )


def _norm(path: str) -> str:
    """`path` with `.`, `..` and repeated slashes worked out, as the file system reads them; `/` and `~` stay roots."""
    rooted = path.startswith(("/", "~"))
    parts: list[str] = []
    for i, part in enumerate(path.split("/")):
        if part in ("", ".") and not (i == 0 and part == "" and path.startswith("/")):
            continue
        if part == "..":
            if parts and parts[-1] != ".." and not (len(parts) == 1 and rooted):
                parts.pop()
            elif not rooted:
                parts.append("..")
            continue
        parts.append(part)
    if path.startswith("/"):
        return "/" + "/".join(parts[1:]) if parts and parts[0] == "" else "/" + "/".join(parts)
    return "/".join(parts) or "."


def _resolve(base: str, path: str) -> str:
    if path.startswith(("/", "~")) or not base:
        return _norm(path)
    return _norm(base.rstrip("/") + "/" + path)


def _outside_project(path: str, start: str) -> bool:
    """Whether a resolved path is outside the project (the agent's folder, `start`) and outside the temp folders."""
    if start == ANYWHERE:
        return False
    if path.startswith("~"):
        return True
    if path.startswith("/"):
        if _TEMP_RE.match(path):
            return False
        root = _norm(start) if start.startswith("/") else ""
        return not (root and (path == root or path.startswith(root.rstrip("/") + "/")))
    return path == ".." or path.startswith("../")


class _Writes:
    """The files one command line could write, judged together: each must be a written-out path in the project or a
    temp folder, and not one that decides what trusted programs run."""

    def __init__(self, command: str, commands: list, start: str):
        self.known, self.reset = _set_paths(command, commands)
        self.start = start
        masked = _mask(command, "<>")
        # The shell expands `*?[` and `{` only where they aren't quoted: `mkdir -p "app/[slug]"` names one folder.
        self.globs = masked is None or bool(re.search(r"[*?\[]", masked))
        self.braces = masked is None or "{" in masked
        self.bases: list[str] = ["" if start == ANYWHERE else start]  # the sentinel is no folder

    def dynamic(self, path: str) -> bool:
        if re.search(r"[$`\x01]", path):
            return True
        return bool((self.globs and re.search(r"[*?\[]", path)) or (self.braces and "{" in path))

    def unsafe(self, target: str, bases: list[str] | None = None) -> bool:
        target = _put_known(target, self.known, self.reset)
        for p in _braces(target) if self.braces else [target]:
            if self.dynamic(p) or protected_path(p):
                return True
            if self.start != ANYWHERE and not p.startswith(("/", "~")) and _norm(p).split("/")[0] == "..":
                return True  # above whichever folder it is written from
            for base in bases if bases is not None else self.bases:
                if self.dynamic(base):
                    return True
                r = _resolve(base, p)
                if protected_path(r) or _outside_project(r, self.start):
                    return True
        return False

    def link_source(self, source: str) -> bool:
        """`ln`'s target is not written, but a link to a protected folder, to one outside the project, or to a folder
        that holds protected files (`~/.config`, `node_modules`) makes a second name for them."""
        source = _put_known(source, self.known, self.reset)
        return any(
            self.dynamic(p) or protected_path(p) or self.unsafe(p) or self.holds_protected(p) for p in _braces(source)
        )

    def holds_protected(self, folder: str) -> bool:
        folder = folder.rstrip("/") or "/"
        return any(self.unsafe(folder + "/" + n) and not protected_path(n) for n in _CHILD_NAMES)

    def into(self, dest: str, source: str) -> bool:
        """Copying or moving `source` into the folder `dest` creates `dest/<name>`: `mv fish ~/.config/`."""
        name = source.rstrip("/").rsplit("/", 1)[-1]
        if name and name not in (".", "..") and not self.dynamic(name) and self.unsafe(dest.rstrip("/") + "/" + name):
            return True
        # Or its contents land there: `mv d .claude` when there is no .claude yet, `cp -T`, BSD `cp -R d/ dest`.
        return self.holds_protected(dest)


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
    if head not in _WRITE_CAPABLE and head != "find" and not re.fullmatch(r"python[0-9.]*", head):
        return out
    for i, a in enumerate(args):
        name, eq, value = a.partition("=")
        long = a.startswith("--") or (head in _SINGLE_DASH_LONG and a.startswith("-") and len(name) > 2)
        if long and _OUT_NAME_RE.fullmatch(name) and not _NOT_A_FILE_RE.search(name):
            values = [value] if eq else [n for n in args[i + 1 : i + 2] if not n.startswith("-")]
            out += values + [m.group(1) for v in values if (m := _TYPED_VALUE_RE.match(v))]
        elif head in _DASH_O_WRITES and a == "-o":
            out += args[i + 1 : i + 2]
        elif head in _DASH_O_WRITES and a.startswith("-o") and not a.startswith("--"):
            out.append(a[2:])
        elif (head == "gitleaks" and a == "-r") or (head == "find" and a in _FIND_WRITES):
            out += args[i + 1 : i + 2]
    if head in _WRITES_ARGS:
        out += [a for a in args if not a.startswith("-")]
    return out


def _sed_files(args: list[str], bsd: bool = True) -> list[str]:
    """The files `sed -i` edits: its plain words past the script (`-e S`, `-f F` or the first plain word). BSD sed reads
    a word after `-i` as a backup suffix (`-i ''`, `-i .bak`) and GNU sed as the script: both readings count."""
    files: list[str] = []
    script = False
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "-f", "--expression", "--file"):
            script, i = True, i + 2
            continue
        if re.fullmatch(r"-[nErsuz]*[ef].+|--expression=.*|--file=.*", a):
            script = True
        elif bsd and a == "-i" and i + 1 < len(args) and (args[i + 1] == "" or args[i + 1].startswith(".")):
            files += _sed_files(args, bsd=False)
            i += 1
        elif not a.startswith("-") or a == "-":
            if script:
                files.append(a)
            else:
                script = True
        i += 1
    return files


def _git_dir(args: list[str]) -> str:
    """The folder git works in, from its `-C` options (each relative to the one before)."""
    here = ""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-C" and i + 1 < len(args):
            d = args[i + 1]
            here = d if not here or d.startswith(("/", "~")) else here.rstrip("/") + "/" + d
        i += 2 if args[i] in ("-C", "-c") else 1
    return here


def _git_rest(args: list[str]) -> list[str]:
    """git's arguments past its own options (`-C dir`, `-c name=value`, `--no-pager`)."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-C", "-c") else 1
    return args[i:]


def _substitutions(command: str) -> list[str]:
    """The text of every `$(…)` and `` `…` `` the shell runs (a redirect in one writes a file too): where the mask marks
    one, and anywhere in a line with an unquoted heredoc, whose body the shell expands."""
    masked = _mask(command, "", True)
    if masked is None or len(masked) != len(command) or re.search(r"<<-?[ \t]*[^'\"\\ \t<]", command):
        return _raw_substitutions(command)
    out: list[str] = []
    i, n = 0, len(masked)
    while i < n - 1:
        if masked[i] in "$\x01" and masked[i + 1] == "_":
            j = i + 1
            while j < n and masked[j] == "_":
                j += 1
            piece = command[i:j]
            if piece.startswith("$(") and piece.endswith(")"):
                out.append(piece[2:-1])
            elif piece.startswith("`") and piece.endswith("`"):
                out.append(piece[1:-1])
            i = j
        else:
            i += 1
    return out


def _raw_substitutions(command: str) -> list[str]:
    out: list[str] = []
    i, n = 0, len(command)
    while i < n:
        if command.startswith("$(", i) and not command.startswith("$((", i):
            j = _raw_close(command, i + 2)
            out.append(command[i + 2 : j - 1])
            i = j
        elif command[i] == "`":
            j = command.find("`", i + 1)
            if j < 0:
                break
            out.append(command[i + 1 : j])
            i = j + 1
        else:
            i += 1
    return out


def _raw_close(command: str, j: int) -> int:
    """Past the `)` that closes a `$(` whose body starts at j, skipping quoted text; the line's end if none."""
    depth, n = 1, len(command)
    while j < n and depth:
        c = command[j]
        if c in "'\"":
            k = command.find(c, j + 1)
            j = n if k < 0 else k + 1
            continue
        depth += {"(": 1, ")": -1}.get(c, 0)
        j += 1
    return j


def _redirects(command: str) -> list[str]:
    """Redirect targets: the line's own, and those in every substitution it runs, however deep. Past a budget of
    work the answer is a target that is never safe (`$`), not a partial list."""
    found: list[str] = []
    todo, seen, work = [command], set(), 0
    while todo:
        line = todo.pop()
        if line in seen:
            continue
        seen.add(line)
        work += len(line)
        if len(seen) > 256 or work > 8 * len(command) + 4096:
            return found + ["$"]
        text = _mask(line, "<>")
        text = line if text is None else text
        found += [t for t in _OUT_RE.findall(text) if t not in ("/dev/null", "-") and not t.isdigit()]
        todo += _substitutions(line)  # their text is masked away above
    return found


def _protected_in(code: str) -> bool:
    """Whether inline code may write a file it doesn't name in writing, or names a protected one. A writer that isn't
    called where it is named (`o = open`, `io.FileIO`) can't be followed: its file is never known."""
    if _HIDDEN_WRITER_RE.search(_PY_TEXT_RE.sub("''", code)):
        return True
    return bool(_WRITES_RE.search(code)) and (bool(_LOOSE_PROTECTED_RE.search(code)) or not _written_paths_ok(code))


_HIDDEN_WRITER_RE = re.compile(r"FileIO|\bopen\b(?![ \t]*\()", re.A)
# Python's strings (also triple-quoted, with escapes) and comments: text, not code.
_PY_TEXT_RE = re.compile(
    r"'''[\s\S]*?'''" + r'|"""[\s\S]*?"""' + r"""|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|#[^\n]*"""
)


# Calls that write a file, and where the file's name is: the first argument, or the object the method is called on.
_PY_WRITE_CALL_RE = re.compile(
    r"\b(open|io\.open|os\.open|codecs\.open|os\.(?:rename|replace|renames|link|symlink|makedirs|mkdir|mkfifo|truncate)"
    r"|shutil\.(?:copy[A-Za-z0-9_]*|move))[ \t]*\("
    r"|\.(write_text|write_bytes|touch|mkdir|rename|replace|symlink_to|hardlink_to|open)[ \t]*\(",
    re.A,
)
_PY_STR_RE = re.compile(r"""[rR]?(?:'([^'\\\n]*)'|"([^"\\\n]*)")""")


def _py_args(code: str, i: int) -> list[str]:
    """The top-level arguments of the call whose `(` is at code[i]."""
    depth, j, start, args = 0, i, i + 1, []
    while j < len(code):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append(code[start:j].strip(" \t\n\r\f\v"))
                return args
        elif c == "," and depth == 1:
            args.append(code[start:j].strip(" \t\n\r\f\v"))
            start = j + 1
        elif c in "'\"":
            k = code.find(c, j + 1)
            j = k if k > 0 else len(code)
        j += 1
    return args


def _written_paths_ok(code: str) -> bool:
    """Every file the code writes is named by a string written out in it (or a name set once to one, or a
    `Path('…')`), and is one the shell rules would let a command write: no name built at run time."""
    literal: dict[str, str] = {}
    counts: dict[str, int] = {}
    statements = code.replace("\r", "\n").replace(";", "\n")  # `p="a.md"; s=open(p).read()`: one statement each
    for m in re.finditer(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=(?!=)[ \t]*([^\n]+?)[ \t]*$", statements):
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
        value = re.fullmatch(r"(?:(?:pathlib\.)?Path[ \t]*\()?[ \t]*" + _PY_STR_RE.pattern + r"[ \t]*\)?", m.group(2))
        if value:
            literal[m.group(1)] = value.group(1) if value.group(1) is not None else value.group(2)
    rebound = re.findall(
        r"\b(?:for|as|global|nonlocal)[ \t]+([A-Za-z_][A-Za-z0-9_]*)|\b([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:[-+*/%|&^]|:)=",
        code,
        re.A,
    )
    for a, b in rebound:
        counts[a or b] = counts.get(a or b, 0) + 2

    def named(expr: str) -> str | None:
        expr = expr.strip(" \t\n\r\f\v")
        m = re.fullmatch(r"(?:(?:pathlib\.)?Path[ \t]*\()?[ \t]*" + _PY_STR_RE.pattern + r"[ \t]*\)?", expr)
        if m:
            return m.group(1) if m.group(1) is not None else m.group(2)
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", expr) and counts.get(expr) == 1 and expr in literal:
            return literal[expr]
        return None

    for m in _PY_WRITE_CALL_RE.finditer(code):
        paren = m.end() - 1
        args = _py_args(code, paren)
        if m.group(1):  # a function: the file is its first argument (both, for a copy or a move)
            if m.group(1) in ("open", "io.open", "codecs.open"):
                mode = args[1] if len(args) > 1 else "'r'"
                if re.fullmatch(r"""(?:mode[ \t]*=[ \t]*)?[rR]?['"][rbt]*['"]""", mode):
                    continue  # reading
            paths = (
                args[:2]
                if m.group(1).startswith(("shutil.", "os.rename", "os.replace", "os.link", "os.symlink"))
                else args[:1]
            )
        else:  # a method: the file is what it is called on (`Path('a').write_text`, `p.write_text`)
            if m.group(2) == "replace" and len(args) > 1:
                continue  # `str.replace(old, new)`, not `Path.replace(target)`
            if m.group(2) == "open" and args and re.fullmatch(r"""(?:mode[ \t]*=[ \t]*)?['"][rbt]*['"]""", args[0]):
                continue
            receiver = re.search(
                r"((?:(?:pathlib\.)?Path[ \t]*\([^()]*\))|[A-Za-z_][A-Za-z0-9_]*)[ \t]*\.$", code[: m.start() + 1]
            )
            paths = [receiver.group(1)] if receiver else ["?"]
            if m.group(2) in ("rename", "replace", "symlink_to", "hardlink_to") and args:
                paths.append(args[0])
        for expr in paths or ["?"]:
            name = named(expr)
            if name is None or protected_path(name) or _outside_project(_norm(name), _START.get()):
                return False
    return True


def _writes_protected(command: str, commands: list, start: str = "") -> bool:
    """Whether the line may write a file outside the project, a protected one, or one it doesn't name in writing."""
    w = _Writes(command, commands, start)
    targets = _redirects(command)
    writes = bool(targets)
    for words, _texts, _piped in commands:
        head, args = _head(words)
        if head == "sed" and any(re.fullmatch(r"-[nErsuz]*i.*|--in-place.*", a) for a in args):
            targets += _sed_files(args)
            writes = True
            continue
        if head in _ENTERS:
            folders = [a for a in args if a and (a == "-" or not a.startswith("-"))]
            if head == "popd" or (head == "pushd" and not folders) or folders[:1] == ["-"]:
                folders = ["$OLDPWD"]  # the folder before: not known here
            elif head == "cd" and not folders:
                folders = ["~"]
            for a in folders[:1]:
                a = _put_known(a, w.known, w.reset)
                w.bases.append("$" + a if w.dynamic(a) or w.dynamic(w.bases[-1]) else _resolve(w.bases[-1], a))
            continue
        found = _out_targets(head, args)
        if head == "git":
            rest = [a for a in _git_rest(args) if not a.startswith("-")]
            if rest[:1] in (["mv"], ["worktree"]):
                here = _git_dir(args)  # `git -C ../other worktree add wt` writes ../other/wt
                found += [t if not here or t.startswith(("/", "~")) else here + "/" + t for t in rest[1:]]
        if head in _WRITERS:
            plain: list[str] = []
            i = 0
            while i < len(args):
                a = args[i]
                if a.startswith("--"):
                    name, eq, value = a.partition("=")
                    if eq:
                        found.append(value)
                    elif len(name) > 3 and "--target-directory".startswith(name) and i + 1 < len(args):
                        found.append(args[i + 1])
                        i += 1
                elif a.startswith("-") and a != "-":
                    found.append(a[2:])  # `cp -t.git/hooks f`: the value of an attached short option
                    if a == "-t" and i + 1 < len(args):
                        found.append(args[i + 1])
                        i += 1
                else:
                    plain.append(a)
                i += 1
            if head == "ln":
                if plain[:-1] and any(w.link_source(s) for s in plain[:-1]):
                    return True
                found += plain[-1:] if len(plain) > 1 else plain
            elif head in ("cp", "mv", "install") and len(plain) > 1:
                dest = plain[-1]
                found.append(dest)
                if any(protected_path(p) for s in plain[:-1] for p in _braces(s)):
                    return True  # `mv .git/config x`
                if any(w.into(dest, s) for s in plain[:-1]):
                    return True
            else:
                found += plain
        found = [t for t in found if t and t != "-"]
        writes = writes or bool(found) or head in _WRITERS or bool(re.fullmatch(r"python[0-9.]*", head))
        if any(w.unsafe(t) for t in found):
            return True
    if any(w.unsafe(t) for t in targets):
        return True
    # A program that names its own files (inline Python, a build) writes where the line has gone.
    return writes and any(w.dynamic(b) or protected_path(b) or _outside_project(b, start) for b in w.bases[1:])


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
            if names > 1 and re.search(r"(?:^|[/:+])(?:pull|pull-requests|merge-requests|pr|changes)/", a, re.I):
                return False  # someone else's change (`pull/123/head`): outside content
    return True


def _git_reaches_out(args: list[str]) -> bool:
    """A pull, or a fetch or ls-remote that names more than the remote: `git fetch -q origin` sends nothing chosen."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-C", "-c") else 1
    sub, rest = (args[i], args[i + 1 :]) if i < len(args) else ("", [])
    return sub == "pull" or (sub in ("fetch", "ls-remote") and len([a for a in rest if not a.startswith("-")]) > 1)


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
    if sub == "init":  # only these: git takes shortened options (`--b` is `--bare`, whose hooks would be obeyed)
        i = 0
        while i < len(rest):
            if rest[i] in ("-b", "--initial-branch"):
                i += 1
            elif not (
                rest[i] in ("-q", "--quiet") or rest[i].startswith("--initial-branch=") or not rest[i].startswith("-")
            ):
                return False
            i += 1
        return True
    if sub == "rm":  # `-f` throws away uncommitted changes, `-r` whole folders: asked about, as `rm -rf` is
        keep = "--cached" in rest  # only the index changes: `git rm -r --cached build` keeps the files
        return all(
            not a.startswith("-")
            or a in ("--cached", "-n", "--dry-run", "-q", "--quiet", "--ignore-unmatch", "--")
            or (keep and re.fullmatch(r"-[rfnq]+|--force|--recursive", a) is not None)
            for a in rest
        )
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
            # Only these: `set -k` makes `NAME=value` anywhere on a line an environment variable for the command.
            ok = all(re.fullmatch(r"[-+][eEuxvfCo]+|pipefail|errexit|nounset|xtrace|noglob|noclobber", a) for a in args)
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
    if head in ("declare", "typeset", "local") and any(re.fullmatch(r"[-+][A-Za-z]*n[A-Za-z]*", a) for a in args):
        return None  # a nameref (`declare -n G=GIT_CONFIG_GLOBAL`) sets the variable it names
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
        if ok and _git_reaches_out(args):
            # Its arguments reach the server (a pull also changes the files): where the session has read outside
            # content, a person sees it first (the secret checks see it everywhere).
            return "read" if _START.get() == ANYWHERE else None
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
def judge_local(command: str, start: str = "") -> str | None:
    """'local' when every command is ordinary local work, 'read' when some only read from GitHub, else None. `start`:
    the folder the shell is in, the project (a write outside it, or a temp folder, is not local work)."""
    token = _START.set(start)
    try:
        return _judge_line(command, start)
    finally:
        _START.reset(token)


def _judge_line(command: str, start: str) -> str | None:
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
    if _expanded_option(command) or _writes_protected(command, commands, start):
        return None
    found = "local"
    for words, texts, _piped in commands:
        verdict = _judge(words, texts, verbatim)
        if verdict is None:
            return None
        if verdict == "read":
            found = "read"
    return found
