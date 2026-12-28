"""Inline Python (`python3 -c …`, `python3 - <<'EOF'`) that only computes, and reads or edits files.

That is what the agent's own file tools do without asking. A script qualifies only when everything it imports is on a
short list of modules with no way to reach the network or start a program, and nothing in it reaches for the operating
system, Python's internals, generated code or deletes. It is a list of what is allowed: anything else is asked about.
Mirrors src/local/inline-python.ts rule for rule; shared cases in xtrom-engine/known_local_cases.json.
"""

from __future__ import annotations

import re
import unicodedata

_MODULES = (
    "json|re|collections|math|datetime|itertools|statistics|csv|textwrap|random|string|decimal|fractions|html"
    "|unicodedata|pathlib|difflib|hashlib|base64|time|io|glob"
)
_NAME = r"[A-Za-z][A-Za-z0-9_]*"
_IMPORT_RE = re.compile(
    rf"(^|\n)[ \t]*(?:import[ \t]+(?:{_MODULES}|sys)(?:[ \t]+as[ \t]+{_NAME})?"
    rf"(?:[ \t]*,[ \t]*(?:{_MODULES}|sys)(?:[ \t]+as[ \t]+{_NAME})?)*"
    rf"|from[ \t]+(?:{_MODULES}|collections\.abc)[ \t]+import[ \t]+({_NAME}(?:[ \t]+as[ \t]+{_NAME})?"
    rf"(?:[ \t]*,[ \t]*{_NAME}(?:[ \t]+as[ \t]+{_NAME})?)*))[ \t]*(?=[;#\n]|$)",
    re.A,
)
_SYS_OK_RE = re.compile(r"\bsys\.(?:argv|stdin|stdout|stderr|exit|version|version_info|maxsize)\b", re.A)
_DUNDER_OK_RE = re.compile(r"\b__name__\b", re.A)
_REACHES_RE = re.compile(
    # Python's internals, private names, frames and code objects.
    r"__|\.[ \t\n\f\v]*_|\.[ \t\n\f\v]*(?:f|tb|gi|cr|ag|co)_|\bmro\b|\bFormatter\b|coding[ \t]*[:=]"
    # Modules that reach the system, however they are got at (`pathlib.os`, `from glob import os`).
    r"|\b(?:os|sys|import|posix|nt|posixpath|ntpath|subprocess|shutil|socket|ctypes|importlib|builtins|types|inspect"
    r"|pickle|marshal|operator|codecs|runpy|pkgutil|zipimport|multiprocessing|asyncio|pty|webbrowser|tempfile"
    r"|gc|copyreg|linecache|bltns)\b"
    # Code made at run time, or reflection.
    r"|\b(?:exec|eval|getattr|setattr|delattr|globals|locals|vars|breakpoint|help)\b|(?<!\bre\.)\bcompile\b"
    r"|\b(?:Function|Method|Code|Module)Type\b"
    r"|\b(?:unlink|rmdir|rmtree|chmod|lchmod|symlink_to|hardlink_to|link_to)\b",
    re.A,
)
# What a shell would replace before Python sees it.
_SHELL_RE = re.compile(r"`|\$[A-Za-z0-9_{(@*#?!$-]")


def only_edits_files(code: str, verbatim: bool) -> bool:
    """Whether the script only computes and works on files. `verbatim`: the shell passes it on unchanged."""
    if not verbatim and _SHELL_RE.search(code):
        return False
    # Python reads look-alike letters as the plain ones, and joins a line ending in a backslash to the next.
    code = unicodedata.normalize("NFKC", re.sub(r"\\\r?\n", "", code)).replace("\r", "\n")
    rest = _DUNDER_OK_RE.sub(
        "name", _SYS_OK_RE.sub("name", _IMPORT_RE.sub(lambda m: m.group(1) + (m.group(2) or ""), code))
    )
    if re.search(r"\bsys[ \t]+as\b", code, re.A):
        return False
    return not _REACHES_RE.search(rest)
