// Shell commands that only do ordinary local development work. After untrusted input a shell command runs without asking
// only when every command in it is on this list. The line is read the way a shell reads it (destructive.ts's reader).
// Mirrors xtrom_sdk/local/known_local.py rule for rule; shared cases in xtrom-engine/known_local_cases.json.
import { closing, readCommands, tick } from "./destructive.ts";
import { onlyEditsFiles } from "./inline-python.ts";

const set = (s: string) => new Set(s.split(" "));
const full = (body: string) => new RegExp(`^(?:${body})$`);

const ASSIGN_RE = /^([A-Za-z_][A-Za-z0-9_]*)\+?=[^\0]*$/;
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** Variables a program or the shell reads to decide what to run, what to load or where to connect, by family. */
const RISKY_VAR_RE = full("(?:GIT|GH|SSH|XDG|GO|CGO|GOOGLE|CARGO|RUST|RUSTUP|NPM|npm|YARN|BUN|DENO|NODE|PNPM|COREPACK|PYTHON|PIP"
  + "|UV|POETRY|CONDA|VIRTUAL|PYTEST|TOX|JEST|VITEST|ESLINT|PRETTIER|TS|PERL|RUBY|GEM|BUNDLE|JAVA|JDK|MAVEN|GRADLE|LD|DYLD"
  + "|DOCKER|KUBE|AWS|AZURE|CLOUDSDK|CURL|WGET|HTTP|HTTPS|ALL|FTP|SOCKS|LESS|MAN|GNUPG|GPG|OPENSSL|SSL|REQUESTS"
  + "|MAKE|GNUMAKE|MYPY|RUFF|BLACK|RIPGREP|JQ|BASH|ZSH|SHELL|HIST|EMACS|VIM|SUDO|DBUS)[A-Za-z0-9_]*"
  + "|[A-Za-z]+_(?:PROXY|proxy)|.*(?:PATH|FLAGS|OPTS|OPTIONS|_HOME|DIR|ASKPASS|RC|CONFIG|_FILE|SOCK|PRELOAD|INIT"
  + "|STARTUP|COMMAND|WRAPPER|EDITOR|PAGER|BROWSER|SHELL)"
  + "|IFS|NF|ENV|PROMPT_COMMAND|PS[0-4]|HOME|CC|CXX|CPP|AR|AS|NM|STRIP|RANLIB|OBJCOPY|VISUAL|TERMINFO|DISPLAY"
  + "|XAUTHORITY|MAKEFILES|RUSTC|RUSTDOC");
/** Known not to change what runs. PYTHONPATH can only add modules the agent could write into the project anyway. */
const HARMLESS_VARS = set("NODE_ENV PYTHONPATH PYTHONUNBUFFERED PYTHONDONTWRITEBYTECODE PYTHONHASHSEED PYTHONIOENCODING PYTHONUTF8 "
  + "PYTHONWARNINGS PYTHONFAULTHANDLER PYTHONDEVMODE NO_COLOR FORCE_COLOR CI TERM COLUMNS LINES LANG LANGUAGE TZ "
  + "DEBUG RUST_BACKTRACE RUST_LOG RUST_TEST_THREADS CGO_ENABLED GOOS GOARCH TMPDIR");
const riskyVar = (name: string) => !HARMLESS_VARS.has(name) && !name.startsWith("LC_") && RISKY_VAR_RE.test(name);
const RESERVED = set("{ } ! if then elif else do while until");
const ENDS = set("done fi } )");
const BIN_RE = /^(?:\/usr\/local|\/opt\/homebrew|\/usr)?\/bin\/([A-Za-z0-9_.+-]+)$/;
// A virtual environment named by a written-out path. Making one (any path through a `.venv` or `venv` folder) is a
// protected write, which asks after outside content; one checked out with the project is project code, like its tests.
const VENV_RE = /^(?:[^ \t\r\n$`*?[{]*\/)?\.?venv\/bin\/(python[0-9.]*|pytest|ruff|mypy|black)$/;
const ACTIVATE_RE = /^(?:[^ \t\r\n$`*?[{]*\/)?\.?venv\/bin\/activate$/;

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
  mypy: ["--python-e"],
  actionlint: ["-shellcheck", "--shellcheck", "-pyflakes", "--pyflakes"],
  pytest: ["-o", "--override-ini", "--pdbcls", "--pyargs"],
  vitest: ["--api", "--ui", "--inspect", "--browser"],
};
/** Options that load a file as code: one in the working directory is project code, one outside it is not local. */
const LOADS_FILE: Record<string, string[]> = {
  mypy: ["--con"],
  eslint: ["-c", "--conf", "--rulesd", "--plugin", "--resolve-plugins", "-f", "--fo", "--parser"],
  pytest: ["-c", "--config-file", "--rootdir", "--confcutdir"],
  jest: ["-c", "--config", "--setup", "--globalS", "--globalT", "--testR", "--testE", "--testS", "--rep", "--trans",
    "--ro", "--preset", "--resolver", "--runner", "--watchP", "--snapshotR", "--proj", "--filter", "--module"],
  vitest: ["-c", "--config", "--globalS", "-r", "--root", "--dir", "--env", "--rep", "--outputF", "--setup", "--pool",
    "--workspace"],
};
/** Test runners run the files they're given: only ones in the working directory count. */
const RUNS_FILES = set("pytest jest vitest");
const OUTSIDE_RE = /^(?:\/|~|\$)|(?:^|\/)\.\.(?:\/|$)/;
const NODE_TEST_RE = full("--test-(?:name|skip)-pattern(?:=.*)?|--test-only|--test-concurrency=[0-9]+|--test-timeout=[0-9]+"
  + "|--test-force-exit|--test-update-snapshots|--experimental-test-coverage|--test-reporter=(?:spec|tap|dot|junit|lcov)"
  + "|--no-warnings|--enable-source-maps|--experimental-strip-types");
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

// ---------------------------------------------------------------- what the shell still expands

/** Programs whose options this file judges one by one. Bash expands a word before the program sees it, so an option
 * can come out of a variable (`rg $X`), braces (`rg {--pre=sh,x}`) or a file name (`rg x *` beside a file called
 * `--pre=sh`) that the checks never saw written. */
const OPTION_RULED = set("rg sort find make npm pnpm yarn bun cargo go git prettier sed awk gh xargs node pytest mypy eslint "
  + "jest vitest actionlint");
const EXPANDS = "*?[]{},$~";
/** Options whose next word is their value, so a quoted expansion there can't become an option. */
const VALUED = set("-m --message -e --regexp -g --glob -t --type -k -name -iname -path -ipath --title -b --body -q --jq "
  + "--author --grep -S -G -A -B -C -F --format --pretty -n --max-count -R --repo");
const BRACE_RE = /\{[^{}]*(?:,|\.\.)[^{}]*\}/;

/** Quoted text with the characters the shell would otherwise expand made plain. */
const blank = (text: string, extra = "") => [...text].map((ch) => (EXPANDS.includes(ch) || extra.includes(ch) ? "_" : ch)).join("");

function maskDouble(src: string, i: number, extra = ""): [number, string] {
  let out = "";
  while (i < src.length) {
    const c = src[i], nxt = src.slice(i + 1, i + 2);
    if (c === "\\" && nxt) {
      out += c + (EXPANDS.includes(nxt) || extra.includes(nxt) ? "_" : nxt);
      i += 2;
    } else if (c === '"') {
      return [i + 1, out];
    } else if ((c === "$" && nxt === "(") || c === "`") {
      const j = (c === "`" ? tick(src, i + 1) : closing(src, i + 2, false, ")", 0)) + 1;
      if (j <= 0) return [-1, ""];
      out += "\x01" + "_".repeat(j - i - 1); // one word, whatever the command prints
      i = j;
    } else if (c === "$") {
      const v = /^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})/.exec(src.slice(i));
      if (v) { // a plain variable keeps its name, so one set in the line to a plain value can be let off
        out += "\x01" + (v[1] ?? v[2]) + "\x02";
        i += v[0].length;
      } else {
        out += "\x01";
        i++;
      }
    } else {
      out += EXPANDS.includes(c) || extra.includes(c) ? "_" : c;
      i++;
    }
  }
  return [-1, ""];
}

/** The line as the reader sees it, with expansion marked: `$` where the shell expands and splits the result, \x01
 * where double quotes keep it one word, and quoted `*?[]{}` made plain. Heredoc bodies are copied as they are.
 * `extra`: characters also made plain inside quotes, heredoc bodies and comments (`<>`, to find real redirects). */
function mask(src: string, extra = ""): string | null {
  const plain = (t: string) => (extra ? [...t].map((ch) => (extra.includes(ch) ? "_" : ch)).join("") : t);
  const out: string[] = [];
  let pending: [string, boolean][] = [];
  const n = src.length;
  let i = 0, word = false;
  while (i < n) {
    const c = src[i], nxt = src.slice(i + 1, i + 2);
    if (c === "\\") {
      out.push(nxt === "\n" ? "\\\n" : "\\" + (EXPANDS.includes(nxt) && nxt ? "_" : nxt));
      i += 2;
      word = word || nxt !== "\n";
    } else if (c === "'" || (c === "$" && nxt === "'")) {
      const start = i + (c === "'" ? 1 : 2);
      let j = start;
      while (j < n && src[j] !== "'") j += c === "$" && src[j] === "\\" ? 2 : 1;
      if (j >= n) return null;
      out.push(src.slice(i, start) + blank(src.slice(start, j), extra) + "'");
      i = j + 1;
      word = true;
    } else if (c === '"' || (c === "$" && nxt === '"')) {
      const start = i + (c === '"' ? 1 : 2);
      const [j, body] = maskDouble(src, start, extra);
      if (j < 0) return null;
      out.push(src.slice(i, start) + body + '"');
      i = j;
      word = true;
    } else if ((c === "$" && nxt === "(") || c === "`") {
      const j = (c === "`" ? tick(src, i + 1) : closing(src, i + 2, false, ")", 0)) + 1;
      if (j <= 0) return null;
      out.push("$" + "_".repeat(j - i - 1));
      i = j;
      word = true;
    } else if (src.startsWith("<<", i) && !src.startsWith("<<<", i)) {
      let j = i + 2;
      const dash = src[j] === "-";
      if (dash) j++;
      while (j < n && " \t".includes(src[j])) j++;
      let k = j;
      while (k < n && !" \t\r\n;&|<>()".includes(src[k])) k++;
      pending.push([src.slice(j, k).replace(/['"\\]/g, ""), dash]);
      out.push(src.slice(i, k));
      i = k;
      word = false;
    } else if (c === "#" && !word) {
      let j = src.indexOf("\n", i);
      if (j < 0) j = n;
      out.push(plain(src.slice(i, j)));
      i = j;
    } else if (c === "\n") {
      out.push(c);
      i++;
      word = false;
      for (const [delim, dash] of pending) {
        while (i < n) {
          let j = src.indexOf("\n", i);
          if (j < 0) j = n;
          const line = src.slice(i, j).replace(/\r+$/, "");
          out.push(plain(src.slice(i, j + 1)));
          i = j + 1;
          if ((dash ? line.replace(/^\t+/, "") : line) === delim) break;
        }
      }
      pending = [];
    } else {
      out.push(c);
      i++;
      word = !" \t\r;&|()<>".includes(c);
    }
  }
  return out.join("");
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Whether a program with judged options could be handed one the shell makes up. Unknown counts as yes. */
function expandedOption(command: string): boolean {
  const masked = mask(command);
  const commands = masked === null ? null : readCommands(masked);
  if (!commands) return true;
  // Variables the line itself sets to one plain word: `R=o/r; gh pr checks -R $R` can't make up an option.
  const plain = new Set<string>(), reset = new Set<string>();
  const plainValue = (v: string) => /^[A-Za-z0-9_./:@%+,=-]*$/.test(v) && !v.startsWith("-");
  for (const c of commands) {
    if (c.words[0] === "for" && c.words[2] === "in") { // `for x in a b c`: plain if every item is
      const items = c.words.slice(3);
      (items.length && items.every(plainValue) ? plain : reset).add(c.words[1]);
      continue;
    }
    for (const w of c.words) {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)\+?=([^]*)$/.exec(w);
      if (m && plainValue(m[2])) plain.add(m[1]);
      else if (m) reset.add(m[1]);
      else if (NAME_RE.test(w)) reset.add(w); // `read X`, `for X in`, `printf -v X`: set some other way
    }
  }
  for (const r of reset) plain.delete(r);
  const names = [...plain].sort().map(escapeRe).join("|");
  const letOff = names
    ? new RegExp(`\\$(?:${names}|\\{(?:${names})\\})(?![A-Za-z0-9_])|\\x01(?:${names})\\x02`, "g")
    : null;
  for (const c of commands) {
    const words = c.words.map((w) => (letOff ? w.replace(letOff, "") : w).replaceAll("\x02", ""));
    const heads = words.map((w) => (BIN_RE.exec(w) ?? VENV_RE.exec(w))?.[1] ?? w);
    if (!heads.some((h) => OPTION_RULED.has(h) || /^python[0-9.]*$/.test(h))) continue;
    for (const [k, w] of words.entries()) {
      if (!w || (ASSIGN_RE.test(w) && !w.includes("$"))) continue;
      const name = w.split("=", 1)[0];
      if (
        w.includes("$") // expanded and split: may become several words, any of them an option
        || "{*?[".includes(w[0]) || (w[0] === "\x01" && (k === 0 || !VALUED.has(words[k - 1])))
        || (w[0] === "-" && /[\x01*?[{]/.test(name))
        || (w[0] === "-" && BRACE_RE.test(w))
      ) return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------- writes that change what runs later

/** Files and folders that decide what trusted programs do: git's own (`core.fsmonitor`, hooks), shell startup files,
 * ssh, folders on PATH, virtual environments and the config of package managers. Writing one makes the next
 * `git status` or shell run whatever was put there, so a command that writes to one is not local. */
const PROTECTED_RE = new RegExp("(?:^|/)\\.git(?:/|$)|(?:^|/)\\.gitconfig$|(?:^|/)\\.config/(?:git|gh|fish)(?:/|$)|(?:^|/)\\.ssh(?:/|$)"
  + "|(?:^|/)(?:HEAD|config)$"
  + "|(?:^|/)\\.(?:bashrc|bash_profile|bash_login|bash_logout|bash_aliases|profile|zshrc|zshenv|zprofile|zlogin"
  + "|zlogout|inputrc|netrc|curlrc|wgetrc|npmrc|yarnrc|yarnrc\\.yml|pypirc|tool-versions)$|(?:^|/)\\.oh-my-zsh(?:/|$)"
  + "|(?:^|/)bunfig\\.toml$|(?:^|/)\\.cargo/config(?:\\.toml)?$|(?:^|/)rust-toolchain(?:\\.toml)?$"
  + "|(?:^|/)\\.?mise(?:\\.local)?\\.toml$|(?:^|/)go/env$"
  + "|(?:^|/)pip\\.conf$|(?:^|/)\\.?venv(?:/|$)|(?:^|/)(?:site|dist)-packages(?:/|$)|\\.pth$"
  + "|(?:^|/)(?:site|user)customize\\.py$|(?:^|/)node_modules/\\.bin(?:/|$)|(?:^|/)shims(?:/|$)"
  + "|(?:^|/)(?:usr/local|opt/homebrew|usr|\\.local|\\.cargo|go|\\.npm-global|\\.bun|\\.deno|\\.yarn|\\.volta"
  + "|\\.linuxbrew|\\.nvm/versions/node/[^/]+)/s?bin(?:/|$)"
  + "|^/s?bin(?:/|$)|^/(?:Users|home)/[^/]+/s?bin(?:/|$)|^(?:~[^/]*|\\$HOME|\\$\\{HOME\\})/s?bin(?:/|$)", "i");
/** Inline code that builds a file name: the line names something on that list. */
const LOOSE_PROTECTED_RE = /git|ssh|\.\w*rc\b|\brc\b|profile|zsh|bash|bin\b|venv|bunfig|cargo|pip|packages|\.pth|customize|config|head|hook|shim|toolchain|tool-versions|mise|alias|\/env\b/i;
const WRITERS = set("cp mv ln install tee touch mkdir");
/** Matter only when the line also writes: `cd .git/hooks && cat > pre-commit`. */
const ENTERS = set("cd pushd");
/** Options that name a file a program writes, wherever they appear. Parity: known_local._OUT_OPTIONS. */
const OUT_OPTIONS = set("--output --out --outfile --outdir --out-file --out-dir --output-file -fprint -fprint0 -fprintf -fls");
const OUT_OPTION_RE = /^--(?:output|out)[A-Za-z-]*=([^]*)$/i;
/** Programs whose `-o FILE` (or `-oFILE`) is the file they write; elsewhere `-o` means something else (`grep -o`). */
const DASH_O_WRITES = set("sort go base64 tree git cargo tsc");
/** Programs whose plain arguments include the file they write: `uniq IN OUT`, `xxd [-r] IN OUT`. */
const WRITES_ARGS = set("uniq xxd");
/** Variables whose value isn't the agent's to choose: a write under one is judged by the rest of its path. */
const ENV_DIRS: [string, string][] = [["TMPDIR", "tmp"], ["TMP", "tmp"], ["TEMP", "tmp"], ["RUNNER_TEMP", "tmp"], ["PWD", "."], ["HOME", "~"]];
const OUT_RE = />{1,2}[|&]?[ \t]*([^ \t\r\n;|&()<>]+)/g;
const WRITES_RE = /\bopen[ \t]*\(|write_text|write_bytes|\.touch|\.mkdir|\.rename|\.replace|copy|move/;

/** Whether writing this file or folder changes what trusted programs run (see PROTECTED_RE). */
export function protectedPath(path: string): boolean {
  let p = path.replace(/["'\\]/g, "");
  if (p.startsWith("file://")) p = p.slice(7);
  if (/^(?:~[^/]*|\$HOME|\$\{HOME\})\//.test(p) && !/^(?:~[^/]*|\$HOME|\$\{HOME\})\/s?bin(?:\/|$)/i.test(p)) p = p.slice(p.indexOf("/") + 1);
  while (p.startsWith("./")) p = p.slice(2);
  return PROTECTED_RE.test(p);
}

/** Variables the line sets once, to one written-out word, and sets in no other way: their value is known. */
function setPaths(commands: { words: string[] }[]): Map<string, string> {
  const values = new Map<string, Set<string>>(), other = new Set<string>();
  for (const { words } of commands) {
    for (const w of words) {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)=([^]*)$/.exec(w);
      if (m && /^[A-Za-z0-9_./:@%+,=-]*$/.test(m[2])) {
        if (!values.has(m[1])) values.set(m[1], new Set());
        values.get(m[1])!.add(m[2]);
      } else if (m || /^[A-Za-z_][A-Za-z0-9_]*\+=/.test(w)) other.add(w.split("=", 1)[0].replace(/\+$/, ""));
      else if (NAME_RE.test(w)) other.add(w); // `read X`, `for X in`, `printf -v X`
    }
  }
  const known = new Map<string, string>();
  for (const [name, v] of values) if (v.size === 1 && !other.has(name)) known.set(name, [...v][0]);
  return known;
}

/** A patch names its files in its text (Codex apply_patch, unified diffs), to the end of the line. */
export const PATCH_PATH_RE = /^(?:\*\*\* (?:Add|Update|Delete) File:|\*\*\* Move to:|\+\+\+ (?:b\/)?|--- (?:a\/)?)[ \t]*([^\t\r\n]*[^\t\r\n ])/gm;
/** Argument names that hold a file or folder; under another name, a value counts only if it looks like a path. */
const PATH_KEY_RE = /path|file|dest|target|dir|folder|uri|url|location|output|^out$|^new|^to$|^name$/i;

/** Whether a file tool's arguments name a protected file: in any field, nested or JSON-encoded, and in a patch.
 *  Parity: known_local.protected_write_in. */
export function protectedWriteIn(value: unknown, key = ""): boolean {
  if (Array.isArray(value)) return value.some((v) => protectedWriteIn(v, key));
  if (value && typeof value === "object") return Object.entries(value).some(([k, v]) => protectedWriteIn(v, k));
  if (typeof value !== "string" || !value.trim()) return false;
  const text = value.trim();
  if (text[0] === "{" || text[0] === "[") {
    try { return protectedWriteIn(JSON.parse(text), key); } catch { /* not JSON */ }
  }
  if (text.includes("\n") || new RegExp(PATCH_PATH_RE.source, "y").test(text)) {
    return [...text.matchAll(PATCH_PATH_RE)].some((m) => protectedPath(m[1]));
  }
  if (PATH_KEY_RE.test(key) || (!/\s/.test(text) && /^(?:[./~]|file:\/\/|[^:]*\/)/.test(text))) return protectedPath(text);
  return false;
}

/** `{a,b}` as the shell expands it (unnested, at most 64 results); a `{x..y}` range of letters stays as written. */
function braces(path: string): string[] {
  const out: string[] = [], todo = [path];
  while (todo.length && out.length < 64) {
    const p = todo.pop()!;
    const m = /\{([^{}]*,[^{}]*)\}/.exec(p) ?? /\{([0-9]+)\.\.[0-9]+\}/.exec(p);
    if (!m) out.push(p);
    else todo.push(...m[1].split(",").map((alt) => p.slice(0, m.index) + alt + p.slice(m.index + m[0].length)));
  }
  return [...out, ...todo];
}

/** A write to a protected file, or to one the shell works out (a glob, a substitution, a variable the line doesn't set
 * to a written-out word). `known`: variables whose value is written out in the line, put in first. */
function dangerousTarget(path: string, known?: Map<string, string>): boolean {
  const values = new Map<string, string>([...ENV_DIRS, ...(known ?? new Map())]);
  const names = [...values.keys()].sort().map(escapeRe).join("|");
  path = path.replace(new RegExp(`\\$(?:(${names})|\\{(${names})\\})(?![A-Za-z0-9_])|\x01(${names})\x02`, "g"),
    (_m, a?: string, b?: string, c?: string) => values.get((a ?? b ?? c)!)!);
  return braces(path).some((p) => /[$`*?[{\x01]/.test(p) || protectedPath(p));
}

/** `path` as seen from `folder`; an absolute or home path stays itself. */
const joined = (folder: string, path: string) =>
  /^(?:[/~]|\$HOME\b|\$\{HOME\})/.test(path) ? path : folder.replace(/\/+$/, "") + "/" + path;

/** A command's program and arguments as judge reads them: past assignments, `time`, `nohup`, `timeout 5` and a `/bin/`
 *  or virtual-environment path. */
function headOf(all: string[]): [string, string[]] {
  let i = 0;
  while (i < all.length && (ASSIGN_RE.test(all[i]) || RESERVED.has(all[i]))) i++;
  let words = all.slice(i);
  while (words.length) {
    const head = (BIN_RE.exec(words[0]) ?? VENV_RE.exec(words[0]))?.[1] ?? words[0];
    if (head === "time" || head === "nohup") words = words.slice(1);
    else if (head === "timeout" && words.length > 1) words = words.slice(2);
    else return [head, words.slice(1)];
  }
  return ["", []];
}

/** The files a command's options or arguments say it writes. */
function outTargets(head: string, args: string[]): string[] {
  const out: string[] = [];
  args.forEach((a, i) => {
    let m: RegExpExecArray | null;
    if (OUT_OPTIONS.has(a.toLowerCase()) || (a === "-o" && DASH_O_WRITES.has(head))) out.push(...args.slice(i + 1, i + 2));
    else if ((m = OUT_OPTION_RE.exec(a))) out.push(m[1]);
    else if (DASH_O_WRITES.has(head) && a.startsWith("-o") && a.length > 2) out.push(a.slice(2));
  });
  if (WRITES_ARGS.has(head)) out.push(...args.filter((a) => !a.startsWith("-")));
  return out;
}

/** Whether inline code that writes files names a protected one (or builds a name). */
const protectedIn = (code: string) => WRITES_RE.test(code) && LOOSE_PROTECTED_RE.test(code);

function writesProtected(command: string, commands: { words: string[] }[]): boolean {
  // Redirects as the shell sees them: not a `>` inside quotes, a heredoc or a comment.
  const text = mask(command, "<>") ?? command;
  const targets = [...text.matchAll(OUT_RE)].map((m) => m[1]).filter((t) => t !== "/dev/null" && t !== "-" && !/^[0-9]+$/.test(t));
  const known = setPaths(commands);
  let writes = targets.length > 0;
  // The folders the line enters, each as reached from the one before: `cd ~/.config && cd git && printf x > config`.
  const entered: string[] = [];
  for (const { words } of commands) {
    let [head, args] = headOf(words); // eslint-disable-line prefer-const
    if (head === "sed" && args.some((a) => /^(?:-[nErsuz]*i[^]*|--in-place[^]*)$/.test(a))) head = "cp";
    if (ENTERS.has(head)) {
      for (const a of args) if (a && !a.startsWith("-")) entered.push(entered.length ? joined(entered[entered.length - 1], a) : a);
      continue;
    }
    let found = outTargets(head, args);
    const sub = args.filter((a) => !a.startsWith("-"));
    if (head === "git" && (sub[0] === "mv" || sub[0] === "worktree")) found.push(...sub.slice(1));
    if (WRITERS.has(head)) {
      args.forEach((a, i) => {
        if (a.startsWith("--")) { if (a.includes("=")) found.push(a.slice(a.indexOf("=") + 1)); }
        else if (a.startsWith("-")) {
          found.push(a.slice(2)); // `cp -t.git/hooks f`: the value of an attached short option
          if (a === "-t") found.push(...args.slice(i + 1, i + 2));
        }
      });
      if (["cp", "mv", "ln", "install"].includes(head) && sub.length) {
        // The destination is written; a source only matters by name (`mv .git/config x`), not by its glob.
        found.push(sub[sub.length - 1]);
        if (sub.slice(0, -1).some((a) => braces(a).some(protectedPath))) return true;
      } else found.push(...sub);
    }
    found = found.filter((t) => t && !t.startsWith("-"));
    writes = writes || found.length > 0 || WRITERS.has(head) || /^python[0-9.]*$/.test(head);
    targets.push(...found);
  }
  if (targets.some((t) => dangerousTarget(t, known) || entered.some((e) => dangerousTarget(joined(e, t), known)))) return true;
  return writes && entered.some((e) => dangerousTarget(e, known));
}

const wordChar = (c: string | undefined) => c !== undefined && /^[A-Za-z0-9_]$/.test(c);

/** A variable set from text joined to another variable (`X=t$Y`), which could spell /dev/tcp. One pass: a pattern for
 * this backtracks on a long line, and a hook that runs past the agent's time limit is skipped. */
function joinedInVar(text: string): boolean {
  const n = text.length;
  let end = 0, stop = 0; // where this word ends, and where a `${…` in it does: each looked for once
  for (let i = 1; i < n;) {
    if (text[i] !== "=") { i++; continue; }
    let named = false;
    for (let k = i - 1; k >= 0 && wordChar(text[k]) && !named; k--) named = !/[0-9]/.test(text[k]);
    if (!named) { i++; continue; }
    for (end = Math.max(end, i + 1); end < n && !" \t\r\n;|&".includes(text[end]); end++);
    const at = text.slice(i + 1, end).lastIndexOf("$(");
    if (at >= 0) { i = i + 1 + at + 2; continue; } // only an assignment after it can count
    for (let k = i + 1; k < Math.min(end, n - 1); k++) {
      if (text[k] !== "$") {
        if (wordChar(text[k]) && text[k] !== "_" && text[k + 1] === "$") return true;
        continue;
      }
      if (text[k + 1] !== "{") continue;
      for (stop = Math.max(stop, k + 2); stop < n && !"} \t\r\n".includes(text[stop]); stop++);
      if (stop + 1 < n && text[stop] === "}" && (text[stop + 1] === "$" || (wordChar(text[stop + 1]) && text[stop + 1] !== "_"))) return true;
    }
    i = end + 1; // the rest of this word has been read
  }
  return false;
}

/** Whether an array index holds a command (`a[$(cmd)]`): bash runs it when it evaluates the index, even from inside
 * quotes. One pass, for the same reason as joinedInVar. */
function arrayRuns(command: string): boolean {
  let opened = false;
  for (let k = 0; k < command.length; k++) {
    const c = command[k];
    if (c === "]" || c === "\n") opened = false;
    else if (c === "[" && k > 0 && wordChar(command[k - 1])) opened = true;
    else if (opened && (c === "`" || (c === "$" && command[k + 1] === "("))) return true;
  }
  return false;
}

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
  return variable && (/\b(?:tcp|udp)\b/.test(text) || joinedInVar(text));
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
  if (/printf?\b[^;{}]*>/.test(program)) return false; // `print > "file"` writes one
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
    case "init": return !rest.some((a) => /^--(?:te|ba|se)/.test(a)); // a bare repository's hooks and config would be obeyed
    case "rebase": return !rest.some((a) => /^(?:-[A-Za-z]*x|--ex)/.test(a)); // `-x cmd`, also bundled: `-rx cmd`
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
  // `HOST/OWNER/REPO` names a server other than GitHub.
  if (args.some((a) => !a.startsWith("-") && !a.startsWith("https://github.com/") && a.split("/").length > 2)) return false;
  return args.length >= 2 && Object.hasOwn(GH, args[0]) && GH[args[0]].has(args[1]);
}

function python(args: string[], texts: string[], verbatim: boolean): boolean {
  let i = 0;
  while (i < args.length && /^-[IuBsEq]+$/.test(args[i])) i++;
  if (args.length > i + 1 && /^-[IuBsEq]*c$/.test(args[i])) return onlyEditsFiles(args[i + 1], false) && !protectedIn(args[i + 1]);
  // The script is the heredoc; piped in, it can't be seen.
  if (i >= args.length || args[i] === "-") {
    return texts.length === 1 && onlyEditsFiles(texts[0], verbatim) && !protectedIn(texts[0]);
  }
  if (args.length === i + 1 && (args[i] === "--version" || args[i] === "-V")) return true;
  if (args[i] !== "-m" || !PY_MODULES.has(args[i + 1])) return false;
  const module = args[i + 1], rest = args.slice(i + 2);
  return toolArgs(module, rest) && !((module === "pytest" || module === "unittest") && outside(rest));
}

/** Whether a file or folder named here (not an option) is outside the working directory. */
const outside = (args: string[]) => args.some((a) => !a.startsWith("-") && OUTSIDE_RE.test(a));

/** The options of a test runner or checker that run or load another program, refused wherever the tool is run from. */
function toolArgs(head: string, args: string[]): boolean {
  if (head === "pytest") { // `-p no:cacheprovider` turns a plugin off; any other `-p` loads one
    for (const [i, a] of args.entries()) {
      if (a.startsWith("-p") && !(a.startsWith("-pno:") || (a === "-p" && (args[i + 1] ?? "").startsWith("no:")))) return false;
    }
  }
  if (Object.hasOwn(RUNS_OTHER, head) && args.some((a) => RUNS_OTHER[head].some((o) => a.startsWith(o)))) return false;
  if (!Object.hasOwn(LOADS_FILE, head)) return true;
  for (const [i, a] of args.entries()) {
    if (!LOADS_FILE[head].some((o) => a.startsWith(o))) continue;
    const value = a.includes("=") ? a.slice(a.indexOf("=") + 1) : a.startsWith("--") || a.length === 2 ? args[i + 1] ?? "" : a.slice(2);
    if (!value || value.startsWith("-") || OUTSIDE_RE.test(value) || /[$`]/.test(value)) return false;
  }
  return true;
}

/** Whether every variable these words set or read into is one that can't change what runs. */
function namesOk(words: string[]): boolean {
  return words.every((w) => {
    const name = ASSIGN_RE.exec(w)?.[1] ?? w;
    return w.startsWith("-") || (NAME_RE.test(name) && !riskyVar(name));
  });
}

/** "local", "read" (only reads, but from GitHub), or null when the command isn't recognised. */
function judge(all: string[], texts: string[], verbatim: boolean): "local" | "read" | null {
  let words = all, args: string[] = [], head = "";
  for (;;) { // a loop, not recursion: `time time … time cmd` is as long as the line allows
    let i = 0;
    for (; i < words.length; i++) {
      const m = ASSIGN_RE.exec(words[i]);
      if (m) {
        if (riskyVar(m[1])) return null;
      } else if (!RESERVED.has(words[i])) break;
    }
    words = words.slice(i);
    if (!words.length || (ENDS.has(words[0]) && words.length === 1)) return "local";
    args = words.slice(1);
    if (words[0] === "for") { // an option in the list would reach a command as `$x`
      return args.length && namesOk(args.slice(0, 1)) && !args.some((a) => a.startsWith("-")) ? "local" : null;
    }
    if (words[0] === "set") { // `set -e -o pipefail`, not `set -- --pre=…`, which `$1` would pass on
      return args.every((a) => /^(?:[-+][A-Za-z]+|pipefail|errexit|nounset|xtrace)$/.test(a)) ? "local" : null;
    }
    head = (BIN_RE.exec(words[0]) ?? VENV_RE.exec(words[0]))?.[1] ?? words[0];
    if (head === "time" || head === "nohup") {
      if (args.length && args[0].startsWith("-")) return null;
      words = args;
    } else if (head === "timeout") {
      if (!(args.length && /^[0-9.]+[smhd]?$/.test(args[0]))) return null;
      words = args.slice(1);
    } else break;
  }
  if (head === "command") return args[0] === "-v" || args[0] === "-V" ? "local" : null;
  if (head === "xargs") {
    while (args.length && /^(?:-0|-r|-[nPL][0-9]*)$/.test(args[0])) args = args.slice(/^-[nPL]$/.test(args[0]) ? 2 : 1);
    return args.length && XARGS.has(args[0]) ? "local" : null;
  }
  if (!toolArgs(head, args) || (RUNS_FILES.has(head) && outside(args))) return null;
  // An array index in a variable's name or value is run when bash evaluates it (`declare -a 'a=([$(cmd)]=1)'`).
  if ((NAMED.has(head) || ["printf", "test", "[", "[[", "unset", "shift", "return", "seq"].includes(head))
    && args.some((a) => a.includes("[") && (a.includes("$(") || a.includes("`")))) return null;
  if (head === "gh") return gh(args) ? "read" : null;
  let ok = false;
  if (PLAIN.has(head)) ok = true;
  else if (head === "make") {
    ok = namesOk(args.filter((a) => a.includes("="))) && args.every((a) => /^[A-Za-z0-9_.=/-]*$/.test(a) && !/^-[A-Za-z]*[fIE]/.test(a));
  } else if (Object.hasOwn(RUNNERS, head)) {
    ok = args.length > 0 && RUNNERS[head].has(args[0]) && !(args[0] === "test" && outside(args.slice(1)));
  }
  else if (head === "printf") ok = args[0] !== "-v" || namesOk(args.slice(1, 2));
  else if (NAMED.has(head)) ok = namesOk(args);
  else if (head === "source" || head === ".") ok = args.length === 1 && ACTIVATE_RE.test(args[0]);
  else if (head === "git") ok = git(args);
  else if (head === "sed") ok = sed(args);
  else if (head === "awk") ok = awk(args);
  else if (/^python[0-9.]*$/.test(head)) ok = python(args, texts, verbatim);
  else if (head === "node") {
    ok = args[0] === "--check" || args[0] === "--version"
      || (args[0] === "--test" && args.slice(1).every((a) => (a.startsWith("-") ? NODE_TEST_RE.test(a) : !OUTSIDE_RE.test(a))));
  }
  return ok ? "local" : null;
}

/** A longer command line isn't read: it waits for a person (the gateway's limit too). */
export const SHELL_MAX_LEN = 64 << 10;
const judged = new Map<string, "local" | "read" | null>(); // one tool call asks several times about the same line

/** "local" when every command is ordinary local work, "read" when some only read from GitHub, else null. */
export function judgeLocal(command: string): "local" | "read" | null {
  if (judged.has(command)) return judged.get(command)!;
  const verdict = command.length > SHELL_MAX_LEN ? null : judgeUncached(command);
  if (judged.size >= 64) judged.delete(judged.keys().next().value!);
  judged.set(command, verdict);
  return verdict;
}

function judgeUncached(command: string): "local" | "read" | null {
  if (hiddenSocket(command)) return null;
  // An array index is run when bash evaluates it (`[[ 'a[$(cmd)]' -eq 0 ]]`), even from inside quotes.
  if (arrayRuns(command)) return null;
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
  if (expandedOption(command) || writesProtected(command, commands)) return null;
  let found: "local" | "read" = "local";
  for (const c of commands) {
    const verdict = judge(c.words, unseen ? [] : c.stdin, verbatim);
    if (!verdict) return null;
    if (verdict === "read") found = "read";
  }
  return found;
}
