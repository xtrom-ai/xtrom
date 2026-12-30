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
from xtrom_sdk.local.known_local import judge_local, protected_path  # noqa: E402

COUNT = 3000
SEED = 20261230

HEADS = (
    "rg sort find make npm pnpm yarn bun cargo go git gh sed awk xargs node python3 pytest mypy jest vitest eslint "
    "actionlint prettier cat echo ls head wc grep cp mv ln tee touch mkdir cd pushd source . declare export local "
    "read printf test [ unset seq .venv/bin/pytest ../.venv/bin/python /usr/bin/rg time timeout"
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
    "--test --check --setupFiles --globalSetup=/tmp/g -shellcheck --compress-program=sh --hostname=evil -0"
).split()
NAMES = "X R S F D id f i n PATH XDG_CONFIG_HOME GOPROXY NODE_ENV PYTHONPATH DEBUG LC_ALL _".split()
PATHS = (
    ".git/config .git/hooks/pre-commit ~/.bashrc ~/.ssh/authorized_keys /usr/local/bin/x .venv/bin/activate "
    "node_modules/.bin/x out.txt build/x /dev/null notes.md src/app.py $HOME/bin/x ~/.npmrc"
).split()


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
    "x.pth sitecustomize.py node_modules .bin Users home u tmp notes.md .github .gitignore gitx bin2 .venvx"
).split()
DIRS = "src .git/hooks .git ~/.ssh /tmp/x ./build . .. it's ~/bin /usr/local/bin node_modules/.bin .github".split()


def path(r: random.Random) -> str:
    p = "/".join(r.choice(PATH_PARTS) for _ in range(r.randint(1, 4)))
    return r.choice(["", "./", "/", "'", '"']) + p + r.choice(["", "/", "'", '"'])


def shell_dir(r: random.Random) -> list[str]:
    folders = r.sample(DIRS, r.randint(1, 2))
    tool_input = {
        "command": line(r),
        **dict(zip(r.sample(["cwd", "directory", "workdir"], len(folders)), folders, strict=True)),
    }
    judged = with_shell_dir("Bash", tool_input)["command"]
    return [tool_input["command"], *folders[:1], *(folders[1:] or [""]), judge_local(judged) or "other"]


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
    paths = []
    for p in sorted({path(r) for _ in range(1500)}):
        paths.append([p, protected_path(p)])
    dirs = [shell_dir(r) for _ in range(600)]
    out = os.path.join(HERE, "..", "known_local_fuzz.json")
    with open(out, "w") as f:
        json.dump({"seed": SEED, "cases": cases, "paths": paths, "shell_dir": dirs}, f, indent=0, ensure_ascii=True)
        f.write("\n")
    counts: dict[str, int] = {}
    for _c, v in cases:
        counts[v] = counts.get(v, 0) + 1
    print(
        f"wrote {len(cases)} cases to known_local_fuzz.json: {counts}; {len(paths)} paths "
        f"({sum(p for _, p in paths)} protected); {len(dirs)} shell calls with a folder"
    )


if __name__ == "__main__":
    main()
