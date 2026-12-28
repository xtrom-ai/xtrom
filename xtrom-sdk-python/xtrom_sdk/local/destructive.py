"""Commands that delete or overwrite a lot at once, and are asked about even in a clean session.

Reads a shell command the way a shell would (quotes, heredocs, substitutions, wrappers such as `sudo`), so a command
that only MENTIONS a delete (a commit message, a search, a README) is left alone. Mirrors src/local/destructive.ts rule
for rule; shared cases in xtrom-engine/catastrophic_cases.json. This catches accidents, not a determined attacker: a
delete inside a script, a file the command reads, or an interpreter's code can't be seen here.
"""

from __future__ import annotations

import re

# A command: its words, the heredoc/here-string text it reads, and the command piped into it.
_Cmd = tuple[list[str], list[str], "_Cmd | None"]
Hit = tuple[str, str]  # (rule id for the local audit log, what to tell the person)

_MAX_DEPTH = 4
_PLAIN_RE = re.compile(r"[A-Za-z0-9_./:=@%+,~^*?\[\]!-]+")
_ROUGH_RE = re.compile(r"[;&|\n()`]+")
_TARGETS = frozenset(
    "/ /* ~ ~/ ~/* $HOME $HOME/ $HOME/* ${HOME} ${HOME}/ ${HOME}/* . ./ ./* .. ../ * "
    "/Users /home /root /etc /usr /var /opt /System".split(" ")
)
# `$'…'` escapes; one that names a character by its code is marked with a NUL, not decoded.
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"'}
_RESERVED = frozenset("{ } ! if then elif else do while until".split(" "))
# Wrappers that run the command after them, with their options that take a value.
_WRAPPERS = {
    "sudo": "-u -g -h -p -C -T -U -r -t -D -R --user --group --host --prompt --chdir",
    "doas": "-u -C",
    "nohup": "",
    "time": "-f -o",
    "command": "",
    "exec": "-a",
    "env": "-u -C --unset --chdir",
    "nice": "-n",
    "ionice": "-c -n",
    "timeout": "-s -k --signal --kill-after",
    "stdbuf": "-i -o -e",
    "caffeinate": "-t -w",
    "xargs": "-n -I -P -L -d -s -a -E",
}
_SHELLS = frozenset("sh bash zsh dash ksh fish su".split(" "))
_SHELL_C_RE = re.compile(r"-[A-Za-z]*c[A-Za-z]*")
_SSH_VALUED = frozenset("-i -p -l -o -F -J -L -R -D -W -b -c -E -e -I -m -O -Q -S -w -B".split(" "))
_TEXT_TOOLS = frozenset("echo printf cat".split(" "))
_PROTECTED_REF_RE = re.compile(r"^\+?(HEAD:)?(refs/heads/)?(main|master)$|:(refs/heads/)?(main|master)$")
_SQL_DESTROY_RE = re.compile(r"\b(drop[ \t\r\n]+(table|database|schema)|truncate[ \t\r\n]+table)\b", re.I)
_SQL_CLIENTS = frozenset({"psql", "mysql", "mariadb", "sqlite3"})

# Infrastructure and database CLIs whose delete commands take a whole resource (and often its backups) with them.
# Each pattern is the command's words in order: `a|b` is either, `*` is any one word.
_PACKAGES = {"aws-cdk": "cdk", "@railway/cli": "railway"}
_DESTROY = {
    "terraform": ["destroy"],
    "tofu": ["destroy"],
    "terragrunt": ["destroy", "run-all|run destroy", "stack run destroy"],
    "pulumi": ["destroy"],
    "cdk": ["destroy"],
    "railway": ["volume|service|environment|project delete"],
    "fly": ["app|apps|volume|volumes|machine|machines|mpg|postgres destroy"],
    "flyctl": ["app|apps|volume|volumes|machine|machines|mpg|postgres destroy"],
    "heroku": ["apps:destroy|pg:reset|addons:destroy"],
    "supabase": ["projects|branches delete"],
    "neon": ["projects|branches|databases delete"],
    "neonctl": ["projects|branches|databases delete"],
    "pscale": ["database|branch delete"],
    "turso": ["db|group destroy"],
    "doctl": ["databases|projects|apps delete", "compute|kubernetes * delete"],
    "wrangler": ["d1 delete", "r2 bucket delete", "kv namespace delete"],
    "kubectl": [
        "delete ns|namespace|namespaces|pv|pvc|persistentvolume|persistentvolumes|persistentvolumeclaim"
        "|persistentvolumeclaims"
    ],
    "aws": [
        "rds delete-db-instance|delete-db-cluster",
        "dynamodb delete-table",
        "s3 rb",
        "s3api delete-bucket",
        "ec2 delete-volume|delete-snapshot",
        "cloudformation delete-stack",
        "eks delete-cluster",
        "efs delete-file-system",
        "kms schedule-key-deletion",
    ],
    "gcloud": [
        "projects delete",
        "sql instances|databases delete",
        "container clusters delete",
        "compute disks delete",
        "storage buckets delete",
    ],
    "az": [
        "group|aks|disk delete",
        "storage account delete",
        "sql server|db|mi delete",
        "mysql|postgres server|flexible-server delete",
        "cosmosdb delete",
    ],
    "gh": ["repo delete"],
}

_HTTP = frozenset("curl wget http https xh xhs invoke-restmethod invoke-webrequest irm iwr".split(" "))
_PS_HTTP = frozenset("invoke-restmethod invoke-webrequest irm iwr".split(" "))
# Short options that take a value, and the ones whose value matters here.
_SHORT_VALUED = {
    "curl": "AbcCdDeEFHhKmoPQrtTuUwxXyYz",
    "wget": "OoUePtTQwaiBARDIXl",
    "http": "aAops",
    "gh": "XfFHqtp",
}
_SHORT_NAMES = {
    "curl": {"X": "request", "H": "header", "d": "data", "F": "form", "x": "proxy", "K": "config"},
    "wget": {"i": "config"},
    "http": {},
    "gh": {"X": "request", "H": "header", "f": "data", "F": "data"},
}
_LONG_VALUED = frozenset(
    (
        "request method header data data-raw data-binary data-urlencode data-ascii json form form-string url-query "
        "body-data post-data field raw-field url user user-agent referer cookie cookie-jar output output-document "
        "proxy preproxy proxy-user noproxy connect-timeout max-time retry retry-delay retry-max-time cacert capath "
        "cert cert-type key key-type pass resolve connect-to unix-socket write-out config upload-file "
        "oauth2-bearer interface aws-sigv4 limit-rate dump-header max-redirs range input jq template hostname "
        "cache preview auth auth-type session timeout tries wait"
    ).split(" ")
)
_DATA = frozenset(
    "data data-raw data-binary data-urlencode data-ascii json form form-string url-query body-data post-data field "
    "raw-field".split(" ")
)
_REROUTED = frozenset("proxy preproxy resolve connect-to unix-socket config".split(" "))
_PS_SWITCHES = frozenset(
    "-usebasicparsing -skipcertificatecheck -usedefaultcredentials -disablekeepalive -passthru "
    "-allowunencryptedauthentication -skiphttperrorcheck -skipheadervalidation -verbose -noproxy".split(" ")
)
_METHOD_RE = re.compile(r"[A-Za-z]+")
_OVERRIDE_RE = re.compile(r"^x-(?:http-method(?:-override)?|method-override)[ \t]*:[ \t]*delete[ \t]*$", re.I)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_PORT_RE = re.compile(r":[0-9]*$")
_LOCAL_RE = re.compile(
    r"localhost|[a-z0-9.-]+\.localhost|127(?:\.[0-9]{1,3}){3}|0\.0\.0\.0|\[::1\]|host\.docker\.internal"
)
_PRIVATE_RE = re.compile(
    r"[a-z0-9.-]+\.test|10(?:\.[0-9]{1,3}){3}|192\.168(?:\.[0-9]{1,3}){2}|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.[0-9]{1,3}){2}"
)
_MUTATION_RE = re.compile(r"(?<![A-Za-z0-9_])mutation(?![A-Za-z0-9_])")
_VERB = "(?:[Dd]elete|[Dd]estroy|[Pp]urge|[Ww]ipe|[Dd]rop)"
_GRAPHQL_DELETE_RE = re.compile(
    rf"(?<![A-Za-z0-9_$.])(?:(?:(?:bulk|batch|force|hard)_?)?{_VERB}(?:[A-Z_][A-Za-z0-9_]{{0,60}})?"
    r"|[A-Za-z][A-Za-z0-9_]{0,60}(?:Delete|Destroy|Purge|Wipe|Drop|_delete|_destroy)(?:Many|All|Bulk|ById)?)"
    r"[ \t\r\n]{0,20}[({]"
)
_ESCAPED_SPACE_RE = re.compile(r"\\[nrt]")


# ---------------------------------------------------------------- reading the command


def _tick(src: str, i: int) -> int:
    """The unescaped backtick at or after i, or -1."""
    while i < len(src):
        if src[i] == "\\":
            i += 2
        elif src[i] == "`":
            return i
        else:
            i += 1
    return -1


def _close(src: str, i: int, ps: bool, close: str, level: int) -> int:
    """The bracket that closes the group whose content starts at i, or -1."""
    if level > 16:
        return -1
    opened, esc, count = "(" if close == ")" else "{", "`" if ps else "\\", 0
    while i < len(src):
        c = src[i]
        if c == esc:
            i += 2
        elif c == "'":
            i = src.find("'", i + 1) + 1
            if i == 0:
                return -1
        elif c == '"':
            i = _skip_double(src, i + 1, ps, level + 1)
            if i < 0:
                return -1
        elif c == close:
            if count == 0:
                return i
            count -= 1
            i += 1
        else:
            count += c == opened
            i += 1
    return -1


def _skip_double(src: str, i: int, ps: bool, level: int) -> int:
    esc = "`" if ps else "\\"
    while i < len(src):
        c = src[i]
        if c == esc:
            i += 2
        elif c == '"':
            return i + 1
        elif c == "$" and src[i + 1 : i + 2] == "(":
            i = _close(src, i + 2, ps, ")", level + 1) + 1
            if i == 0:
                return -1
        elif c == "`":
            i = _tick(src, i + 1) + 1
            if i == 0:
                return -1
        else:
            i += 1
    return -1


def _double(src: str, i: int, ps: bool, depth: int, out: list[_Cmd], heredoc: bool) -> tuple[str, int] | None:
    """Text of a double-quoted string (or an expanding heredoc) from i; the commands it runs are added to `out`."""
    esc, text = "`" if ps else "\\", []
    while i < len(src):
        c, nxt = src[i], src[i + 1 : i + 2]
        if c == esc and nxt:
            if ps or nxt in '"\\$`':
                text.append(nxt)
            elif nxt != "\n":
                text.append(c + nxt)
            i += 2
        elif c == '"' and not heredoc:
            if not (ps and nxt == '"'):
                return "".join(text), i + 1
            text.append('"')
            i += 2
        elif (c == "$" and nxt == "(") or (c == "`" and not ps):
            j = _substitution(src, i, ps, depth, out)
            if j < 0:
                return None
            text.append(src[i:j])
            i = j
        else:
            text.append(c)
            i += 1
    return ("".join(text), i) if heredoc else None


def _substitution(src: str, i: int, ps: bool, depth: int, out: list[_Cmd]) -> int:
    """Read `$(…)` or a backtick pair at i, adding its commands to `out`. The index after it, or -1."""
    if src[i] == "`":
        j = _tick(src, i + 1)
        inner = src[i + 1 : j].replace("\\`", "`")
    else:
        j = _close(src, i + 2, ps, ")", 0)
        inner = src[i + 2 : j]
    nested = _commands(inner, ps, depth + 1) if j >= 0 else None
    if nested is None:
        return -1
    out.extend(nested)
    return j + 1


def _commands(src: str, ps: bool, depth: int) -> list[_Cmd] | None:
    """The simple commands in a shell command line, or None when it doesn't parse (unbalanced, or nested too deep)."""
    if depth > _MAX_DEPTH:
        return None
    out: list[_Cmd] = []
    cur: _Cmd = ([], [], None)
    buf: list[str] = []
    in_word, skip = False, ""  # skip: what the next word is ("drop" a redirect's file, "here" a here-string)
    heredocs: list[tuple[_Cmd, str, bool, bool]] = []
    esc, i, n = "`" if ps else "\\", 0, len(src)

    def end_word() -> None:
        nonlocal in_word, skip
        if in_word:
            word = "".join(buf)
            buf.clear()
            in_word = False
            if skip == "here":
                cur[1].append(word)
            elif not skip:
                cur[0].append(word)
            skip = ""

    def end_command() -> None:
        nonlocal cur, skip
        end_word()
        skip = ""
        if cur[0]:
            out.append(cur)
        cur = ([], [], None)

    while i < n:
        plain = _PLAIN_RE.match(src, i)
        if plain:
            buf.append(plain.group(0))
            in_word, i = True, plain.end()
            continue
        c, nxt = src[i], src[i + 1 : i + 2]
        if c == esc:
            if nxt == "\n":
                i += 2
            elif src[i + 1 : i + 3] == "\r\n":
                i += 3
            else:
                buf.append(nxt)
                in_word = True
                i += 2
        elif c == "'":
            j = src.find("'", i + 1)
            if j < 0:
                return None
            buf.append(src[i + 1 : j])
            in_word, i = True, j + 1
        elif c == "$" and nxt == "'" and not ps:
            i += 2
            while i < n and src[i] != "'":
                if src[i] == "\\" and i + 1 < n:
                    i += 1
                    buf.append(_ANSI.get(src[i], "\0" + src[i]))
                else:
                    buf.append(src[i])
                i += 1
            if i >= n:
                return None
            in_word, i = True, i + 1
        elif c == '"' or (c == "$" and nxt == '"' and not ps):
            quoted = _double(src, i + (1 if c == '"' else 2), ps, depth, out, False)
            if quoted is None:
                return None
            buf.append(quoted[0])
            in_word, i = True, quoted[1]
        elif (c == "$" and nxt == "(") or c == "`":
            j = _substitution(src, i, ps, depth, out)
            if j < 0:
                return None
            buf.append(src[i:j])
            in_word, i = True, j
        elif ps and c in "({":  # PowerShell groups and script blocks are values: read inside, keep the command whole
            j = _close(src, i + 1, ps, ")" if c == "(" else "}", 0)
            nested = _commands(src[i + 1 : j], ps, depth + 1) if j >= 0 else None
            if nested is None:
                return None
            out.extend(nested)
            buf.append(src[i : j + 1])
            in_word, i = True, j + 1
        elif c == "#" and not in_word:
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif c in " \t\r":
            end_word()
            i += 1
        elif c == "\n":
            end_command()
            i += 1
            for owner, delim, dash, expand in heredocs:
                lines: list[str] = []
                while i < n:
                    j = src.find("\n", i)
                    j = n if j < 0 else j
                    line = src[i:j].rstrip("\r")
                    i = j + 1
                    if (line.lstrip("\t") if dash else line) == delim:
                        break
                    lines.append(line)
                text = "\n".join(lines)
                owner[1].append(text)
                if expand and _double(text, 0, ps, depth, out, True) is None:
                    return None
            heredocs = []
        elif c == "&" and nxt == ">" and not ps:
            i += 1
        elif c == "|":
            end_command()
            if nxt == "|":
                i += 2
            else:
                cur = ([], [], out[-1] if out else None)
                i += 1
        elif c in ";&()":
            end_command()
            i += 1
        elif c in "<>":
            if in_word and all("0" <= d <= "9" for part in buf for d in part):  # `2>`: a file descriptor
                buf.clear()
                in_word = False
            end_word()
            if src.startswith("<<<", i):
                skip = "here"
                i += 3
            elif src.startswith("<<", i) and not ps:
                i += 2
                dash = src[i : i + 1] == "-"
                i += dash
                while i < n and src[i] in " \t":
                    i += 1
                j = i
                while j < n and src[j] not in " \t\r\n;&|<>()":
                    j += 1
                word = src[i:j]
                delim = word.replace("'", "").replace('"', "").replace("\\", "")
                heredocs.append((cur, delim, dash, delim == word))
                i = j
            else:
                skip = "drop"
                i += 1
                while i < n and src[i] in ">|&":
                    i += 1
        else:
            buf.append(c)
            in_word = True
            i += 1
    end_command()
    return out


def _rough(src: str) -> list[_Cmd]:
    """For a command line that doesn't parse: split at every separator, quoted or not, so nothing is let off."""
    out: list[_Cmd] = []
    for seg in _ROUGH_RE.split(src):
        words = [w for w in (t.strip("'\"") for t in re.split(r"[ \t\r]+", seg)) if w]
        if words:
            out.append((words, [], None))
    return out


# ---------------------------------------------------------------- judging one command


def _base(word: str) -> str:
    name = re.split(r"[/\\]", word)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _past_options(words: list[str], i: int, valued: frozenset[str]) -> int:
    while i < len(words) and words[i].startswith("-"):
        i += 1
        if words[i - 1] == "--":
            break
        i += words[i - 1] in valued
    return i


def _unwrap(words: list[str]) -> list[str]:
    """The command itself, past assignments, `if`/`do`/`{` and wrappers such as `sudo -u deploy` or `timeout 60`."""
    i = 0
    while i < len(words):
        name = _base(words[i])
        if words[i] in _RESERVED or ("=" in words[i] and not words[i].startswith("-")):
            i += 1
        elif name in _WRAPPERS:
            if name == "command" and words[i + 1 : i + 2] in (["-v"], ["-V"]):
                return []  # only looks the command up
            i = _past_options(words, i + 1, frozenset(_WRAPPERS[name].split(" "))) + (name == "timeout")
        else:
            break
    return words[i:]


def _packaged(words: list[str]) -> list[str] | None:
    """What a package runner runs (`npx cdk@2 destroy`, `pnpm dlx cdk destroy`), or None when it isn't one."""
    name, i = _base(words[0]), 1
    if name in ("pnpm", "yarn", "npm", "bun"):
        if words[1:2] and words[1] in ("dlx", "exec", "x"):
            i = 2
        elif name not in ("pnpm", "yarn"):
            return None
    elif name not in ("npx", "bunx", "pnpx"):
        return None
    i = _past_options(words, i, frozenset({"-p", "--package", "-c", "--call"}))
    if i >= len(words):
        return []
    tool = words[i][:1] + words[i][1:].split("@", 1)[0]
    return [_PACKAGES.get(tool, tool), *words[i + 1 :]]


def _follows(pattern: str, args: list[str], kinds: bool) -> bool:
    """Whether the arguments are this subcommand. Options are skipped, with the value one may take."""
    want, k, value = pattern.split(" "), 0, False
    for a in args:
        if a.startswith("-"):
            value = a != "--" and "=" not in a
            continue
        names = [a, *(p.split("/", 1)[0] for p in a.split(","))] if kinds and k else [a]
        if want[k] == "*" or any(x in want[k].split("|") for x in names):
            k, value = k + 1, False
            if k == len(want):
                return True
        elif not value:
            return False
        else:
            value = False
    return False


def _infra(name: str, args: list[str]) -> Hit | None:
    if name == "dropdb":  # its -h is the host
        return None if "--help" in args else ("database_cli", "dropdb")
    if name not in _DESTROY or {"--help", "-help", "-h"} & set(args) or "help" in (args[:1] + args[-1:]):
        return None
    if name in ("kubectl", "aws"):
        dry = [a for a in args if a in ("--dry-run", "--dryrun") or a.startswith("--dry-run=")]
        if dry and not {"--dry-run=none", "--dry-run=false"} & set(dry):
            return None
    if name == "gcloud" and args[:1] and args[0] in ("alpha", "beta"):
        args = args[1:]
    if any(_follows(p, args, name == "kubectl") for p in _DESTROY[name]):
        return "infra_cli", f"{name} deleting a whole resource"
    if name in ("terraform", "tofu", "terragrunt") and {"-destroy", "--destroy"} & set(args):
        if any(_follows(p, args, False) for p in ("apply", "run-all|run apply")):
            return "infra_cli", f"{name} apply -destroy"
    if name == "aws" and "--recursive" in args and _follows("s3 rm", args, False):
        return "infra_cli", "aws s3 rm --recursive"
    return None


def _is_local(dest: str, private_ok: bool) -> bool:
    """Whether a URL (or bare host) is this machine, or a private address when those are let through. A host we can't
    read, such as a variable, isn't."""
    authority = re.split(r"[/?#]", _SCHEME_RE.sub("", dest), maxsplit=1)[0]
    if "\\" in authority:
        return False
    host = _PORT_RE.sub("", authority.rsplit("@", 1)[-1]).lower()
    return bool(_LOCAL_RE.fullmatch(host) or (private_ok and _PRIVATE_RE.fullmatch(host)))


def _deletes_by_graphql(text: str) -> bool:
    return bool(_MUTATION_RE.search(text) and _GRAPHQL_DELETE_RE.search(_ESCAPED_SPACE_RE.sub(" ", text)))


def _http(name: str, args: list[str], stdin: str, whole: bool, private_ok: bool) -> Hit | None:
    """An HTTP client's request: an HTTP DELETE, or a GraphQL mutation that deletes, to somewhere else. `whole`: the
    full command line holds such a mutation, for a body passed in a variable or on stdin."""
    method, dests, data, headers, rerouted = "", [], [], [], False
    tool = "http" if name in ("http", "https", "xh", "xhs") else name
    i = 0
    if name in _PS_HTTP or any(a.lower().startswith("-method") for a in args):
        while i < len(args):
            flag, sep, val = args[i].partition(":") if args[i].startswith("-") else ("", "", args[i])
            flag = flag.lower()
            i += 1
            if flag and not sep and flag not in _PS_SWITCHES and i < len(args) and not args[i].startswith("-"):
                val = args[i]
                i += 1
            if flag.startswith("-met") or flag.startswith("-custom"):
                method = val.upper()
            elif flag.startswith("-b"):
                data.append(val)
            elif flag == "-proxy":
                rerouted = True
            elif flag in ("", "-uri") and val:
                dests.append(val)
    else:
        while i < len(args):
            a, opt, val = args[i], "", ""
            i += 1
            if a.startswith("--"):
                opt, sep, val = a[2:].partition("=")
                if not sep and opt in _LONG_VALUED and i < len(args):
                    val = args[i]
                    i += 1
            elif a.startswith("-") and len(a) > 1:
                for k in range(1, len(a)):
                    if a[k] in _SHORT_VALUED[tool]:
                        opt, val = _SHORT_NAMES[tool].get(a[k], ""), a[k + 1 :]
                        if not val and i < len(args):
                            val = args[i]
                            i += 1
                        break
            else:
                dests.append(a)
            if opt in ("request", "method"):
                method = val.upper()
            elif opt == "header":
                headers.append(val)
            elif opt == "url":
                dests.append(val)
            elif opt in _DATA:
                data.append(val)
            elif opt in _REROUTED:
                rerouted = True
    if tool == "http":
        if len(dests) > 1 and _METHOD_RE.fullmatch(dests[0]):
            method, dests = dests[0].upper(), dests[1:]
        data += dests[1:]
        dests = ["localhost" if d.startswith(":") else d for d in dests[:1]]
    if tool != "gh" and dests and not rerouted and all(_is_local(d, private_ok) for d in dests):
        return None
    if method == "DELETE" or any(_OVERRIDE_RE.search(h) for h in headers):
        return "http_delete", "an HTTP DELETE to a remote service"
    unseen = any("$" in d or "@-" in d for d in data)
    if _deletes_by_graphql(" ".join([*data, stdin])) or (unseen and whole):
        return "graphql_delete", "a GraphQL delete mutation sent to a remote API"
    return None


def _files(cmd: str, args: list[str]) -> Hit | None:
    opts = [a for a in args if a.startswith("-")]
    targets = [a for a in args if not a.startswith("-")]
    short = "".join(o[1:] for o in opts if not o.startswith("--"))
    if cmd == "rm":
        if "--no-preserve-root" in args:
            return "rm", "rm --no-preserve-root"
        hit = next((t for t in targets if t in _TARGETS), None)
        if hit and ("r" in short.lower() or "--recursive" in opts):
            return "rm", f"rm -r {hit}"
    if cmd == "dd" and any(a.startswith("of=/dev/") for a in args):
        return "device", "dd onto a device"
    if cmd.startswith("mkfs"):
        return "device", "mkfs"
    if cmd in ("chmod", "chown") and "R" in short and any(t in _TARGETS for t in targets):
        return "permissions", f"{cmd} -R on a whole tree"
    if cmd == "git" and "push" in args:
        force = "f" in short or any(o.startswith("--force") for o in opts) or any(t.startswith("+") for t in targets)
        if force and any(_PROTECTED_REF_RE.search(t) for t in targets):
            return "force_push", "force-push to main/master"
    return None


def _judge(cmd: _Cmd, whole: bool, private_ok: bool, depth: int) -> Hit | None:
    words = _unwrap(cmd[0])
    if not words:
        return None
    packaged = _packaged(words)
    if packaged is not None:
        return _infra(_base(packaged[0]), packaged[1:]) if packaged else None
    name, args = _base(words[0]), words[1:]
    stdin = "\n".join(cmd[1])
    if cmd[2] is not None and cmd[2][0][:1] and _base(cmd[2][0][0]) in _TEXT_TOOLS:
        stdin += "\n" + " ".join(cmd[2][0][1:]) + "\n" + "\n".join(cmd[2][1])
    inner: list[tuple[str, bool]] = []  # command lines this command runs
    if name not in _TEXT_TOOLS:
        for i in range(len(words) - 2):
            if _base(words[i]) in _SHELLS:  # also `docker exec db sh -c …`, `find … -exec sh -c …`
                k = next((j for j in range(i + 1, len(words) - 1) if _SHELL_C_RE.fullmatch(words[j])), 0)
                if k:
                    inner.append((words[k + 1], False))
                break
    if name in _SHELLS and stdin:
        inner.append((stdin, False))
    elif name == "eval":
        inner.append((" ".join(args), False))
    elif name in ("pwsh", "powershell"):
        k = next((j for j, a in enumerate(args) if a.lower() in ("-command", "-c")), -1)
        if k >= 0:
            inner.append((" ".join(args[k + 1 :]), True))
    elif name == "ssh":
        inner.append((" ".join(args[_past_options(args, 0, _SSH_VALUED) + 1 :]), False))
    if depth < _MAX_DEPTH:
        for text, ps in inner:
            hit = _find(text, ps, private_ok, depth + 1)
            if hit:
                return hit
    if name in _SQL_CLIENTS and _SQL_DESTROY_RE.search(" ".join(args) + "\n" + stdin):
        return "sql", "DROP/TRUNCATE in a database"
    if name in _HTTP or (name == "gh" and args[:1] == ["api"]):
        return _http(name, args[1:] if name == "gh" else args, stdin, whole, private_ok)
    return _files(name, args) or _infra(name, args)


def _find(command: str, ps: bool, private_ok: bool, depth: int) -> Hit | None:
    whole = _deletes_by_graphql(command)
    parsed = _commands(command, ps, depth)
    for cmd in _rough(command) if parsed is None else parsed:
        hit = _judge(cmd, whole, private_ok, depth)
        if hit:
            return hit
    return None


def find_destructive(command: str, powershell: bool = False, private_ok: bool = False) -> Hit | None:
    """(rule, what) for a command that can delete or overwrite a lot at once, or None. `private_ok` lets HTTP deletes
    to private addresses and `.test` hosts through, for agents that can only block. `what` is fixed wording, never tool
    input."""
    return _find(command, powershell, private_ok, 0)
