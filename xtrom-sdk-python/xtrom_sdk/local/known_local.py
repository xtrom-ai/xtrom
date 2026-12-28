"""Shell commands that only do ordinary local development work.

After untrusted input a shell command runs without asking only when every command in it is on this list. The line is
read the way a shell reads it (destructive.py's reader), so quoted text is not mistaken for a command and a command
hidden by quotes, substitutions or wrappers is still judged. Anything not recognised, or not readable, is not local.
Mirrors src/local/known-local.ts rule for rule; shared cases in xtrom-engine/known_local_cases.json.
"""

from __future__ import annotations

import re

from .destructive import _commands
from .inline_python import only_edits_files

_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\+?=[^\0]*")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Variables that change which program runs, or what it loads.
_RISKY_VAR_RE = re.compile(
    r"PATH|IFS|NF|ENV|BASH_ENV|SHELL|SHELLOPTS|BASHOPTS|PROMPT_COMMAND|PS[0-4]|CDPATH|FPATH|ZDOTDIR|PAGER|EDITOR|VISUAL"
    r"|BROWSER|MAKEFLAGS|MAKEFILES|GNUMAKEFLAGS|LESSOPEN|LESSCLOSE|RUSTC|RUSTDOC|CC|CXX|HOME|[A-Z]+_PROXY|[a-z]+_proxy"
    r"|RUSTFLAGS|GOROOT|(LD|DYLD|GIT|GH|NODE(?!_ENV$)|NPM|npm|CARGO|GO|PERL|RUBY|JAVA|RIPGREP|RUSTC|JQ)_.*"
    r"|GOFLAGS|PYTHON(?!PATH$|UNBUFFERED$|DONTWRITEBYTECODE$|HASHSEED$|IOENCODING$|UTF8$|WARNINGS$).*"
)
_RESERVED = frozenset("{ } ! if then elif else do while until".split(" "))
_ENDS = frozenset("done fi } )".split(" "))
_BIN_RE = re.compile(r"(?:/usr/local|/opt/homebrew|/usr)?/bin/([A-Za-z0-9_.+-]+)")
_VENV_RE = re.compile(r"(?:[^ \t\r\n$`]*/)?\.?venv/bin/(python[0-9.]*|pytest|ruff|mypy|black)")
_ACTIVATE_RE = re.compile(r"(?:[^ \t\r\n$`]*/)?\.?venv/bin/activate")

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
}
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
_JOINED_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*=(?![^ \t\r\n;|&]*\$\()[^ \t\r\n;|&]*(?:[A-Za-z0-9]\$|\$\{[^} \t\r\n]*\}[A-Za-z0-9$])"
)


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
    return variable and bool(re.search(r"\b(?:tcp|udp)\b", text, re.A) or _JOINED_RE.search(text))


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
    if sub == "init":
        return not any(a.startswith("--te") for a in rest)
    if sub == "rebase":
        return not any(a.startswith(("-x", "--ex")) for a in rest)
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
    return len(args) >= 2 and args[0] in _GH and args[1] in _GH[args[0]]


def _python(args: list[str], texts: list[str], verbatim: bool) -> bool:
    i = 0
    while i < len(args) and re.fullmatch(r"-[IuBsEq]+", args[i]):
        i += 1
    if len(args) > i + 1 and re.fullmatch(r"-[IuBsEq]*c", args[i]):
        return only_edits_files(args[i + 1], False)
    if args[i : i + 1] in ([], ["-"]):  # the script is the heredoc; piped in, it can't be seen
        return len(texts) == 1 and only_edits_files(texts[0], verbatim)
    if args[i:] in (["--version"], ["-V"]):
        return True
    return args[i : i + 1] == ["-m"] and args[i + 1 : i + 2] != [] and args[i + 1] in _PY_MODULES


def _names_ok(words: list[str]) -> bool:
    """Whether every variable these words set or read into is one that can't change what runs."""
    for w in words:
        m = _ASSIGN_RE.fullmatch(w)
        name = m.group(1) if m else w
        if not w.startswith("-") and (not _NAME_RE.fullmatch(name) or _RISKY_VAR_RE.fullmatch(name)):
            return False
    return True


def _judge(words: list[str], texts: list[str], verbatim: bool) -> str | None:
    """'local', 'read' (only reads, but from GitHub), or None when the command isn't recognised."""
    i = 0
    while i < len(words):
        m = _ASSIGN_RE.fullmatch(words[i])
        if m:
            if _RISKY_VAR_RE.fullmatch(m.group(1)):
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
        return "local" if all(re.fullmatch(r"[-+][A-Za-z]+|pipefail|errexit|nounset|xtrace", a) for a in args) else None
    m = _BIN_RE.fullmatch(head) or _VENV_RE.fullmatch(head)
    if m:
        head = m.group(1)
    if head in ("time", "nohup"):
        return _judge(args, texts, verbatim) if not args[:1] or not args[0].startswith("-") else None
    if head == "timeout":
        return _judge(args[1:], texts, verbatim) if args and re.fullmatch(r"[0-9.]+[smhd]?", args[0]) else None
    if head == "command":
        return "local" if args[:1] in (["-v"], ["-V"]) else None
    if head == "xargs":
        while args and re.fullmatch(r"-0|-r|-[nPL][0-9]*", args[0]):
            args = args[2:] if re.fullmatch(r"-[nPL]", args[0]) else args[1:]
        return "local" if args and args[0] in _XARGS else None
    if head in _RUNS_OTHER and any(a.startswith(_RUNS_OTHER[head]) for a in args):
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
        ok = bool(args) and args[0] in _RUNNERS[head]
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
        ok = args[:1] in (["--test"], ["--check"], ["--version"])
    else:
        ok = False
    return "local" if ok else None


def judge_local(command: str) -> str | None:
    """'local' when every command is ordinary local work, 'read' when some only read from GitHub, else None."""
    if _hidden_socket(command):
        return None
    # An array index is run when bash evaluates it (`[[ 'a[$(cmd)]' -eq 0 ]]`), even from inside quotes.
    if re.search(r"[A-Za-z0-9_]\[[^\]\n]*(?:\$\(|`)", command):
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
    found = "local"
    for words, texts, _piped in commands:
        verdict = _judge(words, texts, verbatim)
        if verdict is None:
            return None
        if verdict == "read":
            found = "read"
    return found
