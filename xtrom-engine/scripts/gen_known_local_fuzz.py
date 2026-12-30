#!/usr/bin/env python3
"""Generate xtrom-engine/known_local_fuzz.json: random command lines and what the coding-agent hook makes of them.

The lines are put together from pieces that exercise how a shell reads a line (quotes, variables, braces, globs,
substitutions, redirects, heredocs, loops, array indexes) around the programs and paths the rules name. The verdicts
are COMPUTED by the Python reference (xtrom_sdk.local.known_local.judge_local); the TypeScript SDK and the Go gateway
must reproduce every one. The named cases in known_local_cases.json hold the hand-written intent; this file only holds
the three runtimes to each other. Seeded, so the file only changes when the generator or the rules do.

Run from xtrom-engine/:  python3 scripts/gen_known_local_fuzz.py
"""

from __future__ import annotations

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "..", "xtrom-sdk-python"))

from xtrom_sdk.local.hook import with_shell_dir  # noqa: E402
from xtrom_sdk.local.known_local import judge_local, protected_path, protected_write_in  # noqa: E402

COUNT = 4000
SEED = 20261230

HEADS = (
    "rg sort find make npm pnpm yarn bun cargo go git gh sed awk xargs node python3 pytest mypy jest vitest eslint "
    "actionlint prettier cat echo ls head wc grep cp mv ln tee touch mkdir cd pushd source . declare export local "
    "read printf test [ unset seq .venv/bin/pytest ../.venv/bin/python /usr/bin/rg time timeout uniq xxd base64 tsc "
    "tree install /bin/cp nohup"
).split()
SUBS = {
    "git": "status diff log show add commit fetch pull config worktree rebase grep".split(),
    "gh": "pr issue run api repo".split(),
    "npm": "test run build lint".split(),
    "go": "test build vet".split(),
    "cargo": "test build".split(),
}
WORDS = "src a.py f x README.md tests/ main 1 o/r 48 view list ./x ../x /tmp/x ~/x -- - . ..".split()
OPTIONS = (
    "-n -l -q -v -x -e -k -c -f -o -p -i -r -R -S -C -m --json --jq --pre=sh --pre --exec --output=/tmp/x "
    "--config --config=/tmp/c --python-executable=/tmp/p --shellcheck=sh -pno:cacheprovider -p --require=./r.js "
    "--test --check --setupFiles --globalSetup=/tmp/g -shellcheck --compress-program=sh --hostname=evil -0 "
    "-o -o.git/config -t -t.git/hooks --output=.git/config --outFile -fprint -rx -d --bare -C 5"
).split()
NAMES = "X R S F D id f i n PATH XDG_CONFIG_HOME GOPROXY NODE_ENV PYTHONPATH DEBUG LC_ALL _".split()
PATHS = (
    ".git/config .git/hooks/pre-commit ~/.bashrc ~/.ssh/authorized_keys /usr/local/bin/x .venv/bin/activate "
    "node_modules/.bin/x out.txt build/x /dev/null notes.md src/app.py $HOME/bin/x ~/.npmrc .GIT/config r/HEAD "
    "~/.pyenv/shims/x .g[i]t/config .{g,}it/config $(printf .git)/x $HOME/.zlogin $TMPDIR/x {a,b}.txt src/*.py config "
    "~/.config/go/env rust-toolchain.toml git/config .bin/jest hooks/pre-commit /Users/u/repo/a.txt ../other/a "
    "~/notes.txt /tmp/y ~/Library/LaunchAgents/x.plist .claude/settings.json .git./config GIT~1/config caf\u00e9.md "
    "app/[slug]/page.tsx .vscode/tasks.json ~/.config/fish/ $OLDPWD/x weights.pth /Users/Jos\u00e9/app/a.py "
    ".gi\u200ct/config .\u017fsh/x .\uff47it/config .husky/pre-commit .githooks/x ~/.claude.json lefthook.yml "
    ".pre-commit-config.yaml"
).split()
# Lines shaped like ways around the rules: writes hidden in substitutions, options and folders.
SHAPES = (
    "x=$(cat a > {p})",
    "ln -s {p} cfg && printf x > cfg/git/config",
    "git rm -r --cached {p}",
    "git rm -f {p}",
    "git -C {p} fetch origin main",
    "git pull --rebase origin main",
    "git ls-remote origin {p}",
    "python3 -c \"import io; io.FileIO('{p}','w')\"",
    "python3 -c \"o=open; o('{p}','w')\"",
    "mv d {p}",
    "cp -R tmpl/ {p}",
    "git -C {p} worktree add wt",
    "pytest --cov-report=xml:{p}",
    "vitest run --outputFile.junit={p}",
    "cd {p} && python3 -c \"open('x','w')\"",
    "echo ';F=' >/dev/null; echo x > $F; F={p}",
    "echo $(true) $($(echo $(cat a > {p})))",
    'echo "$F" "${HOME}x" $(cat a > {p})',
    'echo "$id$id" $(cat a > {p}) "${n}"',
    'echo "$(cat a > {p})"',
    "echo `cat a > {p}`",
    "sed -i 's/a/b/' {p} notes.md",
    "sed -i '' -e 's/a/b/' {p}",
    "sed -i .bak {p}",
    "ln -s {p} link",
    "cp --target-directory {p} a",
    "cp -t {p} a",
    "mv fish {p}",
    "cp -r d/. {p}",
    "cd && cp a {p}",
    "cd - && echo x > {p}",
    "pushd /tmp && popd && echo x > {p}",
    "git -C . mv a {p}",
    "echo x > $F; F={p}",
    "F={p}; echo x > $F",
    "F={p} echo x > $F",
    "export TMPDIR={p}; cp a $TMPDIR/x",
    "eslint -o {p} .",
    "ruff check -o {p} .",
    "vitest run --outputFile {p}",
    "pytest --junitxml={p}",
    "mypy --html-report {p} src",
    "go test -coverprofile={p} ./...",
    "find . -fprint {p}",
    'mkdir -p "{p}"',
    "touch '{p}'",
    "cd {p} && touch a",
    "python3 -c \"open('{p}','w').write('x')\"",
    "python3 -c \"p='{p}'; open(p,'w')\"",
)
OTHER_LINES = (
    "git apply p.diff",
    "git fetch origin pull/1/head:pr",
    "git fetch origin main",
    "git init --t=tpl r",
    "git init --b r",
    "git init -b main r",
    "git init -q",
    "declare -n G=GIT_CONFIG_GLOBAL",
    "set -k; git status",
    "set -euo pipefail",
    "set -o noclobber",
    "git fetch origin refs/pull-requests/7/from",
    "git fetch origin refs/changes/01/1/1",
    "typeset -n x=y",
    "local -rn z=w",
    "ruff check --output-format concise .",
    "sed -i.bak 's/a/b/' f.md",
    "mkdir -p {src,tests}/unit",
    "cp src/*.py build/",
    "cat > f.md <<'EOF'\nuse `a > b`\nEOF",
)


def var(r: random.Random) -> str:
    name = r.choice(NAMES)
    return r.choice([f"${name}", f"${{{name}}}", f'"${name}"', f"${{{name}:-{r.choice(WORDS + OPTIONS)}}}"])


def word(r: random.Random) -> str:
    kind = r.random()
    w = r.choice(WORDS)
    if kind < 0.30:
        return w
    if kind < 0.50:
        return r.choice(OPTIONS)
    if kind < 0.58:
        return var(r)
    if kind < 0.64:
        return r.choice([f"'{w}'", f'"{w}"', f"$'{w}'", f"'{r.choice(OPTIONS)}'", f'"{r.choice(OPTIONS)} {w}"'])
    if kind < 0.70:
        return r.choice(["{a,b}", "{--pre=sh,x}", "-{-pre=sh,x}", "{1..3}", "'{a,b}'"])
    if kind < 0.76:
        return r.choice(["*", "src/*.py", "?x", "[ab]", "'*'", '"*"', "\\*"])
    if kind < 0.82:
        return r.choice([f"$(echo {w})", f"$(echo {r.choice(OPTIONS)})", f"`echo {w}`", f'"$(cat {w})"'])
    if kind < 0.86:
        return r.choice(["'a=([$(id)]=1)'", "a[$(id)]", "'a[`id`]'", "x[1]"])
    if kind < 0.93:
        return r.choice(PATHS)
    return r.choice(["#", "# .git", "=>", "'a > .git/config'", '"x >> ~/.bashrc"'])


def command(r: random.Random) -> str:
    parts: list[str] = []
    if r.random() < 0.2:
        name = r.choice(NAMES)
        value = r.choice([*WORDS, *OPTIONS, "$(echo x)", '"a --pre=sh"', "xtrom-ai/xtrom", "/tmp/s"])
        parts.append(f"{name}={value}")
    head = r.choice(HEADS)
    parts.append(head)
    if head in SUBS and r.random() < 0.8:
        parts.append(r.choice(SUBS[head]))
    parts += [word(r) for _ in range(r.randint(0, 4))]
    redirect = r.random()
    if redirect < 0.15:
        parts.append(r.choice([">", ">>", "2>", ">|"]) + " " + r.choice(PATHS + ["$F", '"$F"', "$S/out.txt"]))
    elif redirect < 0.20:
        parts.append("2>&1")
    return " ".join(parts)


def line(r: random.Random) -> str:
    shape = r.random()
    if shape < 0.08:
        return r.choice(SHAPES).replace("{p}", r.choice(PATHS))
    if shape < 0.11:
        return r.choice(OTHER_LINES)
    if shape < 0.10:
        name = r.choice(NAMES)
        items = " ".join(r.choice(WORDS + OPTIONS + ["src/*.py", "$(seq 1 3)"]) for _ in range(r.randint(1, 3)))
        return f"for {name} in {items}; do {command(r)}; done"
    if shape < 0.16:
        body = r.choice(["open('.git/config','a').write('x')", "print(1)", "open('a.md','w').write('x')", "import os"])
        quote = r.choice(["'EOF'", "EOF"])
        return f"{r.choice(['python3 -', 'cat > notes.md', 'cat'])} <<{quote}\n{body}\nEOF"
    if shape < 0.20:
        code = r.choice(["print(1)", "open('x','w').write(1)", "import pathlib", "open('.git/config','a')"])
        return 'python3 -c "' + code + '"'
    cmds = [command(r) for _ in range(r.randint(1, 3))]
    out = cmds[0]
    for c in cmds[1:]:
        out += r.choice([" ; ", " && ", " | ", " || ", "\n"]) + c
    return out


PATH_PARTS = (
    ". .. ~ $HOME ${HOME} / src .git hooks config .gitconfig .config git gh fish .ssh authorized_keys .bashrc .zshrc "
    ".profile .npmrc .yarnrc.yml bunfig.toml .cargo pip.conf .venv venv bin sbin usr local opt homebrew site-packages "
    "x.pth sitecustomize.py node_modules .bin Users home u tmp notes.md .github .gitignore gitx bin2 .venvx "
    ".claude settings.json .vscode tasks.json Library LaunchAgents .git. GIT~1 caf\u00e9 .git::$INDEX_ALLOCATION C:"
).split()
DIRS = (
    "src .git/hooks .git ~/.ssh /tmp/x ./build . .. it's ~/bin /usr/local/bin node_modules/.bin .github ~/.config "
    "node_modules .GIT /Users/u/repo /home/u/repo/.git /Users/u/repo/src /Users/u/other ~/proj /Users/Jos\u00e9/app"
).split()
DIR_KEYS = "cwd Cwd directory workdir WorkingDirectory working_dir path folder".split()


def path(r: random.Random) -> str:
    p = "/".join(r.choice(PATH_PARTS) for _ in range(r.randint(1, 4)))
    return r.choice(["", "./", "/", "'", '"']) + p + r.choice(["", "/", "'", '"'])


def shell_dir(r: random.Random) -> list:
    """[command, {folder arguments}, the agent's folder, verdict]."""
    folders = r.sample(DIRS, r.randint(0, 2))
    args = dict(zip(r.sample(DIR_KEYS, len(folders)), folders, strict=True))
    start = r.choice(["", "", "/Users/u/repo", "/Users/u/repo", "/home/u/repo/.git", "/Users/u/.config", "/tmp/w", "*"])
    command = line(r)
    judged = with_shell_dir("Bash", {"command": command, **args})["command"]
    return [command, args, start, judge_local(judged, start) or "other"]


def tool_args(r: random.Random) -> dict:
    """A file tool's arguments, nested or JSON-encoded, sometimes with a patch."""
    key = r.choice(
        ["file_path", "path", "location", "uri", "files", "content", "body", "input", "new_name", "x", "new_string"]
    )
    value: object = r.choice(
        [path(r), r.choice(PATHS), "file://" + path(r), "see " + path(r), "HEAD", "config", path(r).replace("/", "\\")]
    )
    if r.random() < 0.15:
        value = f"*** Begin Patch\n*** {r.choice(['Add', 'Update'])} File: {path(r)}\n+x\n*** End Patch"
    if r.random() < 0.2:
        value = [{"path": value}]
    if r.random() < 0.15:
        value = json.dumps(value)
    return {key: value, **({"content": "x"} if r.random() < 0.5 else {})}


def main() -> None:
    r = random.Random(SEED)
    seen: set[str] = set()
    cases: list[list[str]] = []
    while len(cases) < COUNT:
        c = line(r)
        if c in seen:
            continue
        seen.add(c)
        cases.append([c, judge_local(c) or "other"])
    paths = [[p, protected_path(p)] for p in sorted({path(r) for _ in range(1500)})]
    dirs = [shell_dir(r) for _ in range(1500)]
    writes = [[a, protected_write_in(a)] for a in (tool_args(r) for _ in range(800))]
    out = os.path.join(HERE, "..", "known_local_fuzz.json")
    with open(out, "w") as f:
        doc = {"seed": SEED, "cases": cases, "paths": paths, "shell_dir": dirs, "writes": writes}
        json.dump(doc, f, indent=0, ensure_ascii=True)
        f.write("\n")
    counts: dict[str, int] = {}
    for _c, v in cases:
        counts[v] = counts.get(v, 0) + 1
    print(
        f"wrote {len(cases)} cases to known_local_fuzz.json: {counts}; {len(paths)} paths "
        f"({sum(p for _, p in paths)} protected); {len(dirs)} shell calls with folders; "
        f"{len(writes)} file-tool arguments ({sum(w for _, w in writes)} protected)"
    )


if __name__ == "__main__":
    main()
