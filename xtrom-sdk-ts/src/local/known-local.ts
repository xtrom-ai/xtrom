// Shell commands that only do ordinary local development work. After untrusted input a shell command runs without asking
// only when every command in it is on this list. The line is read the way a shell reads it (destructive.ts's reader).
// Mirrors xtrom_sdk/local/known_local.py rule for rule; shared cases in xtrom-engine/known_local_cases.json.
import { readCommands } from "./destructive.ts";
import { onlyEditsFiles } from "./inline-python.ts";

const set = (s: string) => new Set(s.split(" "));
const full = (body: string) => new RegExp(`^(?:${body})$`);

const ASSIGN_RE = /^([A-Za-z_][A-Za-z0-9_]*)\+?=[^\0]*$/;
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** Variables that change which program runs, or what it loads. */
const RISKY_VAR_RE = full("PATH|IFS|NF|ENV|BASH_ENV|SHELL|SHELLOPTS|BASHOPTS|PROMPT_COMMAND|PS[0-4]|CDPATH|FPATH|ZDOTDIR|PAGER"
  + "|EDITOR|VISUAL|BROWSER|MAKEFLAGS|MAKEFILES|GNUMAKEFLAGS|LESSOPEN|LESSCLOSE|RUSTC|RUSTDOC|CC|CXX|HOME|[A-Z]+_PROXY"
  + "|[a-z]+_proxy|RUSTFLAGS|GOROOT|(LD|DYLD|GIT|GH|NODE(?!_ENV$)|NPM|npm|CARGO|GO|PERL|RUBY|JAVA|RIPGREP|RUSTC|JQ)_.*"
  + "|GOFLAGS|PYTHON(?!PATH$|UNBUFFERED$|DONTWRITEBYTECODE$|HASHSEED$|IOENCODING$|UTF8$|WARNINGS$).*");
const RESERVED = set("{ } ! if then elif else do while until");
const ENDS = set("done fi } )");
const BIN_RE = /^(?:\/usr\/local|\/opt\/homebrew|\/usr)?\/bin\/([A-Za-z0-9_.+-]+)$/;
const VENV_RE = /^(?:[^ \t\r\n$`]*\/)?\.?venv\/bin\/(python[0-9.]*|pytest|ruff|mypy|black)$/;
const ACTIVATE_RE = /^(?:[^ \t\r\n$`]*\/)?\.?venv\/bin\/activate$/;

/** Programs that can't run another program, reach the network or remove files, whatever their arguments. */
const PLAIN = set("ls pwd echo cat head tail wc grep egrep fgrep uniq cut tr diff tree which file stat du df date true false cd "
  + "mkdir touch cp mv ln jq basename dirname realpath readlink sleep test [ [[ : exit return break continue "
  + "shift wait seq tac rev nl column paste comm join fold expand tee md5 md5sum shasum sha256sum cksum base64 xxd "
  + "hexdump od strings cmp uname whoami id ps pgrep sw_vers mktemp rmdir pushd popd type tsc eslint ruff mypy "
  + "black pytest jest vitest gofmt shellcheck actionlint gitleaks unset rg sort find prettier");
const XARGS = set("grep egrep fgrep cat wc ls head tail stat file basename dirname echo du");
const NAMED = set("export local declare typeset readonly read");
const GIT = set("status diff log show add commit branch checkout switch restore stash rev-parse merge rebase blame ls-files mv "
  + "rm init tag grep cat-file ls-tree merge-base describe shortlog rev-list for-each-ref name-rev reflog "
  + "cherry-pick submodule apply check-ignore symbolic-ref count-objects diff-tree show-ref fetch pull ls-remote "
  + "config remote worktree");
const GIT_REMOTE_OPTIONS = set("-q --quiet --all --prune -p --tags --no-tags --rebase --no-rebase --ff-only --unshallow "
  + "--autostash --heads --refs --exit-code --symref -v --verbose");
const RUNNERS: Record<string, Set<string>> = {
  npm: set("test t run lint build"), pnpm: set("test t run lint build"), yarn: set("test run lint build"),
  bun: set("test run"), cargo: set("test build check fmt clippy"), go: set("test build vet fmt"),
};
/** Options that make one of these programs run something else, matched by prefix (long options can be shortened). */
const RUNS_OTHER: Record<string, string[]> = {
  rg: ["--pre", "--hostname-bin"],
  sort: ["--co", "--files0"],
  find: ["-exec", "-execdir", "-delete", "-ok", "-okdir"],
  make: ["--ev", "--fi", "--mak", "-f", "-E", "-I", "--inc"],
  npm: ["--sc", "--node", "--us", "--gl"],
  pnpm: ["--sc", "--node", "--us", "--gl"],
  yarn: ["--sc", "--use"],
  bun: ["--shell", "--preload", "-r"],
  cargo: ["--config"],
  go: ["-exec", "--exec", "-toolexec", "--toolexec", "-vettool", "--vettool"],
  prettier: ["--plugin", "--config"],
};
const PY_MODULES = set("pytest unittest mypy ruff black json.tool py_compile compileall");
const GH: Record<string, Set<string>> = {
  pr: set("view list checks status diff"), issue: set("view list status"), run: set("view list watch"),
  release: set("view list"), repo: set("view list"), workflow: set("view list"), label: set("list"),
};
const GH_API_FLAGS = set("--paginate --slurp -i --include --silent --allow-escape-sequences");
const GH_API_VALUED = set("-q --jq -t --template --cache");

const OPTION_IN_VAR_RE = /(?:^|[ \t\n;&|(])[A-Za-z_][A-Za-z0-9_]*=["']?-/;
const SPLIT_OPTION_RE = /(?:^|[ \t\n;&|(])[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*|'[^']*)[ \t\n]-/;
const TAKES_VAR_RE = /\b(?:rg|sort|find|make|npm|pnpm|yarn|bun|cargo|go|git|prettier|sed|awk|gh|xargs)\b[^;|&\n]*[ \t]\$/;
const TARGET_RE = /[<>]&?[ \t]*([^ \t\r\n;|&()<>]+)/g;
const ONE_VAR_RE = /^\$(?:\{[A-Za-z0-9_]+\}|[A-Za-z0-9_]+)(?:\/[^$`]*)?$/;
const JOINED_RE = /[A-Za-z_][A-Za-z0-9_]*=(?![^ \t\r\n;|&]*\$\()[^ \t\r\n;|&]*(?:[A-Za-z0-9]\$|\$\{[^} \t\r\n]*\}[A-Za-z0-9$])/;

/** Whether a redirect could open bash's /dev/tcp or /dev/udp, spelled out or put together from pieces. */
function hiddenSocket(command: string): boolean {
  if (!/[<>]/.test(command)) return false;
  const text = command.replace(/["'\\]/g, "");
  if (/\/dev\/(?:tcp|udp)|\/dev\/[^ \t\r\n;|&()]*[$*?[{]/.test(text)) return true;
  let variable = false;
  for (const [, target] of text.matchAll(TARGET_RE)) {
    if (/\/(?:tcp|udp)\//.test(target)) return true;
    if (target.includes("$")) {
      if (!ONE_VAR_RE.test(target)) return true;
      variable = true;
    }
  }
  return variable && (/\b(?:tcp|udp)\b/.test(text) || JOINED_RE.test(text));
}

/** The index after the next unescaped `stop`, or -1. A `[…]` that holds `stop` isn't read, so it is refused. */
function sedPart(script: string, from: number, stop: string): number {
  let i = from;
  while (i < script.length) {
    if (script[i] === "\\") i += 2;
    else if (script[i] === "[") {
      let j = i + 1;
      if (script[j] === "^") j++;
      if (script[j] === "]") j++;
      while (j < script.length && script[j] !== "]") {
        const k = /^\[[:.=]/.test(script.slice(j, j + 2)) ? script.indexOf(script[j + 1] + "]", j + 2) : -1;
        j = k >= 0 ? k + 2 : j + 1;
      }
      if (script.slice(i + 1, j).includes(stop)) return -1;
      i = j + 1;
    } else if (script[i] === stop) return i + 1;
    else i++;
  }
  return -1;
}

/** Whether a sed script only prints, deletes and substitutes (no `e`, which runs a command, and no file access). */
function sedScript(script: string): boolean {
  const n = script.length;
  let i = 0;
  while (i < n) {
    const c = script[i];
    if (" \t\n;{}!,$+~0123456789".includes(c)) i++;
    else if (c === "/" || c === "\\") {
      let stop = "/";
      if (c === "\\") {
        stop = script[++i];
        if (!stop) return false;
      }
      i = sedPart(script, i + 1, stop);
      if (i < 0) return false;
      while (i < n && "IM".includes(script[i])) i++;
    } else if ("pdqQDNPnhHgGxl=".includes(c)) i++;
    else if (c === "s" || c === "y") {
      const stop = script[i + 1];
      if (!stop || stop === "\\" || stop === "\n") return false;
      i = sedPart(script, i + 2, stop);
      i = i >= 0 ? sedPart(script, i, stop) : -1;
      if (i < 0) return false;
      while (i < n && "gpiIm0123456789".includes(script[i])) i++;
      if (i < n && !" \t\n;}".includes(script[i])) return false;
    } else return false;
  }
  return true;
}

function sed(args: string[]): boolean {
  const scripts: string[] = [];
  let files = 0;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-e" || a === "--expression") scripts.push(args[++i] ?? "e");
    else if (a.startsWith("--expression=")) scripts.push(a.slice("--expression=".length));
    else if (/^(?:-[nErsuz]+|--quiet|--silent|--regexp-extended|--posix|-[nEr]*i(?:\.[A-Za-z0-9]+)?|--in-place)$/.test(a)) continue;
    else if (a.startsWith("-")) return false;
    else if (a && ++files === 1 && !scripts.length) scripts.push(a);
  }
  // `$` is the last line; `$name` would be a variable whose text isn't known here.
  return scripts.length > 0
    && scripts.every((s) => sedScript(s) && !/\$[A-Za-z_{(]/.test(s.replace(/\$[pdqQ=](?![A-Za-z0-9_])/g, "")));
}

function awk(args: string[]): boolean {
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) {
    if (args[i] === "-F" || args[i] === "-v") i += 2;
    else if (/^-[Fv][^\n]/.test(args[i])) i++;
    else return false;
  }
  const program = i < args.length ? args[i].replaceAll("||", "") : "|";
  return !/\||@|system|getline|inet|\$(?!NF(?![A-Za-z0-9_]))\{?[A-Za-z_]/.test(program);
}

/** A fetch from a remote this repository already has: no address, no helper program. */
function remoteArgs(args: string[]): boolean {
  let names = 0;
  return args.every((a) => {
    if (a.startsWith("-")) return GIT_REMOTE_OPTIONS.has(a) || /^--depth=[0-9]+$/.test(a);
    return (++names === 1 ? /^[A-Za-z0-9][A-Za-z0-9_-]*$/ : /^\+?[A-Za-z0-9][A-Za-z0-9_./*:-]*$/).test(a);
  });
}

function git(args: string[]): boolean {
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) {
    if (args[i] === "-C") i += 2;
    else if (["--no-pager", "-P", "--version"].includes(args[i])) i++;
    else if (args[i] === "-c" && /^(user\.(name|email)|color\.[a-z]+)=[^\0]*$/.test(args[i + 1] ?? "")) i += 2;
    else return false;
  }
  if (i >= args.length) return args.includes("--version");
  const sub = args[i], rest = args.slice(i + 1), first = rest[0];
  if (!GIT.has(sub)) return false;
  switch (sub) {
    case "fetch": case "pull": case "ls-remote": return remoteArgs(rest);
    case "config": return ["--get", "--get-all", "--get-regexp", "--list", "-l"].includes(first);
    case "remote": return !rest.length || (rest.length === 1 && (first === "-v" || first === "show")) || first === "get-url";
    case "submodule": return !rest.length || first === "status" || first === "summary";
    case "worktree": return first === "list" || first === "add";
    case "init": return !rest.some((a) => a.startsWith("--te"));
    case "rebase": return !rest.some((a) => a.startsWith("-x") || a.startsWith("--ex"));
    case "grep": return !rest.some((a) => /^(?:-[A-Za-z]*O|--op)/.test(a));
    default: return true;
  }
}

/** `gh` commands that only read from GitHub. */
function gh(args: string[]): boolean {
  if (args.some((a) => a.startsWith("--hostname") || (a.includes("://") && !a.startsWith("https://github.com/")))) return false;
  for (const [i, a] of args.entries()) { // `-R host/owner/name` names another server
    const repo = /^(?:-R|--repo=)([^\0]+)$/.exec(a);
    if (!repo && a !== "-R" && a !== "--repo") continue;
    const name = repo ? repo[1] : args[i + 1] ?? "";
    if (!/^=?(?:[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+|\$[A-Za-z0-9_]+|\$\{[A-Za-z0-9_]+\})$/.test(name)) return false;
  }
  if (args[0] === "api") {
    const paths: string[] = [];
    for (let i = 1; i < args.length; i++) {
      if (GH_API_VALUED.has(args[i]) || ((args[i] === "-X" || args[i] === "--method") && args[i + 1] === "GET")) i++;
      else if (GH_API_FLAGS.has(args[i]) || /^--(?:jq|template|cache)=/.test(args[i])) continue;
      else if (args[i].startsWith("-")) return false;
      else paths.push(args[i]);
    }
    return paths.length === 1 && /^(?:\/?[A-Za-z0-9{][^:$`]*|repos\/[^:`(]*)$/.test(paths[0]) && paths[0] !== "graphql";
  }
  return args.length >= 2 && Object.hasOwn(GH, args[0]) && GH[args[0]].has(args[1]);
}

function python(args: string[], texts: string[], verbatim: boolean): boolean {
  let i = 0;
  while (i < args.length && /^-[IuBsEq]+$/.test(args[i])) i++;
  if (args.length > i + 1 && /^-[IuBsEq]*c$/.test(args[i])) return onlyEditsFiles(args[i + 1], false);
  // The script is the heredoc; piped in, it can't be seen.
  if (i >= args.length || args[i] === "-") return texts.length === 1 && onlyEditsFiles(texts[0], verbatim);
  if (args.length === i + 1 && (args[i] === "--version" || args[i] === "-V")) return true;
  return args[i] === "-m" && PY_MODULES.has(args[i + 1]);
}

/** Whether every variable these words set or read into is one that can't change what runs. */
function namesOk(words: string[]): boolean {
  return words.every((w) => {
    const name = ASSIGN_RE.exec(w)?.[1] ?? w;
    return w.startsWith("-") || (NAME_RE.test(name) && !RISKY_VAR_RE.test(name));
  });
}

/** "local", "read" (only reads, but from GitHub), or null when the command isn't recognised. */
function judge(all: string[], texts: string[], verbatim: boolean): "local" | "read" | null {
  let i = 0;
  for (; i < all.length; i++) {
    const m = ASSIGN_RE.exec(all[i]);
    if (m) {
      if (RISKY_VAR_RE.test(m[1])) return null;
    } else if (!RESERVED.has(all[i])) break;
  }
  const words = all.slice(i);
  if (!words.length || (ENDS.has(words[0]) && words.length === 1)) return "local";
  let args = words.slice(1);
  if (words[0] === "for") { // an option in the list would reach a command as `$x`
    return args.length && namesOk(args.slice(0, 1)) && !args.some((a) => a.startsWith("-")) ? "local" : null;
  }
  if (words[0] === "set") { // `set -e -o pipefail`, not `set -- --pre=…`, which `$1` would pass on
    return args.every((a) => /^(?:[-+][A-Za-z]+|pipefail|errexit|nounset|xtrace)$/.test(a)) ? "local" : null;
  }
  const head = (BIN_RE.exec(words[0]) ?? VENV_RE.exec(words[0]))?.[1] ?? words[0];
  if (head === "time" || head === "nohup") return !args.length || !args[0].startsWith("-") ? judge(args, texts, verbatim) : null;
  if (head === "timeout") return args.length && /^[0-9.]+[smhd]?$/.test(args[0]) ? judge(args.slice(1), texts, verbatim) : null;
  if (head === "command") return args[0] === "-v" || args[0] === "-V" ? "local" : null;
  if (head === "xargs") {
    while (args.length && /^(?:-0|-r|-[nPL][0-9]*)$/.test(args[0])) args = args.slice(/^-[nPL]$/.test(args[0]) ? 2 : 1);
    return args.length && XARGS.has(args[0]) ? "local" : null;
  }
  if (Object.hasOwn(RUNS_OTHER, head) && args.some((a) => RUNS_OTHER[head].some((o) => a.startsWith(o)))) return null;
  if (head === "gh") return gh(args) ? "read" : null;
  let ok = false;
  if (PLAIN.has(head)) ok = true;
  else if (head === "make") {
    ok = namesOk(args.filter((a) => a.includes("="))) && args.every((a) => /^[A-Za-z0-9_.=/-]*$/.test(a) && !/^-[A-Za-z]*[fIE]/.test(a));
  } else if (Object.hasOwn(RUNNERS, head)) ok = args.length > 0 && RUNNERS[head].has(args[0]);
  else if (head === "printf") ok = args[0] !== "-v" || namesOk(args.slice(1, 2));
  else if (NAMED.has(head)) ok = namesOk(args);
  else if (head === "source" || head === ".") ok = args.length === 1 && ACTIVATE_RE.test(args[0]);
  else if (head === "git") ok = git(args);
  else if (head === "sed") ok = sed(args);
  else if (head === "awk") ok = awk(args);
  else if (/^python[0-9.]*$/.test(head)) ok = python(args, texts, verbatim);
  else if (head === "node") ok = ["--test", "--check", "--version"].includes(args[0]);
  return ok ? "local" : null;
}

/** "local" when every command is ordinary local work, "read" when some only read from GitHub, else null. */
export function judgeLocal(command: string): "local" | "read" | null {
  if (hiddenSocket(command)) return null;
  // An array index is run when bash evaluates it (`[[ 'a[$(cmd)]' -eq 0 ]]`), even from inside quotes.
  if (/[A-Za-z0-9_]\[[^\]\n]*(?:\$\(|`)/.test(command)) return null;
  // An option kept in a variable (`X=--pre=…; rg $X`, or `X="a --pre=…"`, which the shell splits) can't be judged.
  if (OPTION_IN_VAR_RE.test(command) || (SPLIT_OPTION_RE.test(command) && TAKES_VAR_RE.test(command))) return null;
  const commands = readCommands(command);
  // `$'…'` can spell a character by its code, which the reader marks but doesn't decode.
  if (!commands?.length || commands.some((c) => [...c.words, ...c.stdin].some((w) => w.includes("\0")))) return null;
  // A heredoc with a quoted end word reaches the command unchanged. One whose line also has another input (`< file`)
  // can't be judged by its text: the command may read the other one.
  const verbatim = !/<<(?!-?[ \t]*['"\\])/.test(command);
  const unseen = command.split("\n").some((line) => /<<(?:[^\n]*<|[^\n]*\\\r?$)/.test(line));
  // `sed "$p"` prints the last line, unless the command also sets a variable called p.
  if (command.includes("sed") && /(?:^|[^A-Za-z0-9_-])[pdqQ](?:=|[ \t]+in\b|[ \t]*(?:$|[;<\n]))/.test(command)
    && /\$[pdqQ]/.test(command)) return null;
  let found: "local" | "read" = "local";
  for (const c of commands) {
    const verdict = judge(c.words, unseen ? [] : c.stdin, verbatim);
    if (!verdict) return null;
    if (verdict === "read") found = "read";
  }
  return found;
}
