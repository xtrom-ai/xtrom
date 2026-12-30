// Shell commands that only do ordinary local development work. After untrusted input a shell command runs without asking
// only when every command in it is on this list. The line is read the way a shell reads it (destructive.ts's reader).
// Mirrors xtrom_sdk/local/known_local.py rule for rule; shared cases in xtrom-engine/known_local_cases.json.
import { closing, readCommands, tick } from "./destructive.ts";
import { onlyEditsFiles } from "./inline-python.ts";

const set = (s: string) => new Set(s.split(" "));

const ASSIGN_RE = /^([A-Za-z_][A-Za-z0-9_]*)\+?=[^\0]*$/;
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** Variables a program or the shell reads to decide what to run, what to load or where to connect, by family. */
const RISKY_VAR_RE = new RegExp("^(?:(?:GIT|GH|SSH|XDG|GO|CGO|GOOGLE|CARGO|RUST|RUSTUP|NPM|npm|YARN|BUN|DENO|NODE|PNPM|COREPACK|PYTHON|PIP"
  + "|UV|POETRY|CONDA|VIRTUAL|PYTEST|TOX|JEST|VITEST|ESLINT|PRETTIER|TS|PERL|RUBY|GEM|BUNDLE|JAVA|JDK|MAVEN|GRADLE|LD|DYLD"
  + "|DOCKER|KUBE|AWS|AZURE|CLOUDSDK|CURL|WGET|HTTP|HTTPS|ALL|FTP|SOCKS|LESS|MAN|GNUPG|GPG|OPENSSL|SSL|REQUESTS"
  + "|MAKE|GNUMAKE|MYPY|RUFF|BLACK|RIPGREP|JQ|BASH|ZSH|SHELL|HIST|EMACS|VIM|SUDO|DBUS)[A-Za-z0-9_]*"
  + "|[A-Za-z]+_(?:PROXY|proxy)|.*(?:PATH|FLAGS|OPTS|OPTIONS|_HOME|DIR|ASKPASS|RC|CONFIG|_FILE|SOCK|PRELOAD|INIT"
  + "|STARTUP|COMMAND|WRAPPER|EDITOR|PAGER|BROWSER|SHELL)"
  + "|IFS|NF|ENV|PROMPT_COMMAND|PS[0-4]|HOME|CC|CXX|CPP|AR|AS|NM|STRIP|RANLIB|OBJCOPY|VISUAL|TERMINFO|DISPLAY"
  + "|XAUTHORITY|MAKEFILES|RUSTC|RUSTDOC)$");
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
  + "cherry-pick submodule check-ignore symbolic-ref count-objects diff-tree show-ref fetch pull ls-remote "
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
const NODE_TEST_RE = new RegExp("^(?:--test-(?:name|skip)-pattern(?:=.*)?|--test-only|--test-concurrency=[0-9]+|--test-timeout=[0-9]+"
  + "|--test-force-exit|--test-update-snapshots|--experimental-test-coverage|--test-reporter=(?:spec|tap|dot|junit|lcov)"
  + "|--no-warnings|--enable-source-maps|--experimental-strip-types)$");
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

function maskDouble(src: string, i: number, extra = "", aligned = false): [number, string] {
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
      if (aligned) { // every character where it was: `$name` and `${name}` differ in length
        out += v ? "\x01" + "v".repeat(v[0].length - 1) : "\x01";
        i += v ? v[0].length : 1;
      } else if (v) { // a plain variable keeps its name, so one set in the line to a plain value can be let off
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
 * `extra`: characters also made plain inside quotes, heredoc bodies and comments (`<>`, to find real redirects).
 * `aligned`: every character stays where it is in `src`, so a position in one is the same in the other. */
function mask(src: string, extra = "", aligned = false): string | null {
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
      const [j, body] = maskDouble(src, start, extra, aligned);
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

/** A variable's reference (`$X`, `${X}`, or `\x01X\x02`, the reader's mark for one in double quotes), whole names only. */
const VAR_REF_RE = /\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})|\x01([A-Za-z_][A-Za-z0-9_]*)\x02/g;
/** Where the shell reads an assignment: at the start of a command. */
const ASSIGNED_RE = /(?:^|[;&|\n]|&&|\|\|)[ \t]*([A-Za-z_][A-Za-z0-9_]*)=/g;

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
  // Every reference, then the plain ones are let off: a whole name (`$AX` is not `$A`), the others left as they are.
  const letOff = (w: string) => w.replace(VAR_REF_RE, (m: string, a?: string, b?: string, c?: string) => (plain.has((a ?? b ?? c)!) ? "" : m));
  for (const c of commands) {
    const words = c.words.map((w) => (plain.size ? letOff(w) : w).replaceAll("\x02", ""));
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
 * ssh, folders on PATH, virtual environments, agent and editor settings and the config of package managers. Writing
 * one makes the next `git status` or shell run whatever was put there, so a command that writes to one is not local.
 * Matched without regard to case: macOS and Windows file systems ignore it (`.GIT/config` is `.git/config`). A file
 * named `HEAD` makes a folder a git repository (`git -C r log` obeys `r/config`), so writing one is protected anywhere. */
const PROTECTED_RE = new RegExp("(?:^|/)\\.git(?:/|$)|(?:^|/)\\.gitconfig$|(?:^|/)\\.config/(?:git|gh|fish|systemd|autostart|nvim|uv|pnpm)(?:/|$)"
  + "|(?:^|/)\\.ssh(?:/|$)|(?:^|/)HEAD$|(?:^|/)\\.(?:aws|kube)/(?:config|credentials)$|(?:^|/)\\.docker/config\\.json$"
  + "|(?:^|/)\\.(?:bashrc|bash_profile|bash_login|bash_logout|bash_aliases|profile|zshrc|zshenv|zprofile|zlogin"
  + "|zlogout|inputrc|netrc|curlrc|wgetrc|npmrc|yarnrc|yarnrc\\.yml|pypirc|tool-versions|condarc|gemrc|terraformrc"
  + "|vimrc|gvimrc|exrc|emacs)$|(?:^|/)\\.(?:oh-my-zsh|vim|emacs\\.d)(?:/|$)|(?:^|/)Library/Launch(?:Agents|Daemons)(?:/|$)"
  + "|(?:^|/)\\.gradle/init\\.d(?:/|$)|(?:^|/)\\.gradle/init\\.gradle(?:\\.kts)?$|(?:^|/)uv\\.toml$"
  + "|(?:^|/)\\.claude/(?:settings(?:\\.local)?\\.json|hooks|commands|agents|skills|plugins)(?:/|$)|(?:^|/)\\.mcp\\.json$"
  + "|(?:^|/)\\.claude\\.json$|(?:^|/)\\.(?:husky|githooks)(?:/|$)|(?:^|/)\\.?lefthook(?:-local)?\\.ya?ml$"
  + "|(?:^|/)\\.pre-commit-config\\.ya?ml$"
  + "|(?:^|/)\\.(?:codex|gemini|cursor|windsurf|codeium)/(?:config\\.toml|settings\\.json|mcp\\.json|hooks(?:\\.json)?)(?:/|$)"
  + "|(?:^|/)\\.vscode/(?:settings|tasks|launch|extensions)\\.json$|(?:^|/)\\.envrc$"
  + "|(?:^|/)bunfig\\.toml$|(?:^|/)\\.cargo/config(?:\\.toml)?$|(?:^|/)rust-toolchain(?:\\.toml)?$"
  + "|(?:^|/)\\.?mise(?:\\.local)?\\.toml$|(?:^|/)go/env$"
  + "|(?:^|/)pip\\.conf$|(?:^|/)\\.?venv(?:/|$)|(?:^|/)(?:site|dist)-packages(?:/|$)"
  + "|(?:^|/)(?:site|user)customize\\.py$|(?:^|/)node_modules/\\.bin(?:/|$)|(?:^|/)shims(?:/|$)"
  + "|(?:^|/)(?:usr/local|opt/homebrew|usr|\\.local|\\.cargo|go|\\.npm-global|\\.bun|\\.deno|\\.yarn|\\.volta"
  + "|\\.linuxbrew|\\.nvm/versions/node/[^/]+)/s?bin(?:/|$)"
  + "|^/s?bin(?:/|$)|^/(?:Users|home)/[^/]+/s?bin(?:/|$)|^(?:~[^/]*|\\$HOME|\\$\\{HOME\\})/s?bin(?:/|$)", "i");
/** Inline code that builds a file name: the code names something on that list. */
const LOOSE_PROTECTED_RE = new RegExp("git|ssh|\\.[A-Za-z0-9_]*rc\\b|\\brc\\b|profile|zsh|bash|bin\\b|venv|bunfig|cargo|pip|packages|\\.pth"
  + "|customize|config|head|hook|husky|claude|pre-commit|shim|toolchain|tool-versions|mise|alias|/env\\b|launch|systemd"
  + "|autostart|vim|emacs|gradle|docker", "i");
/** Names that are protected only inside a particular folder (`~/.config` + `fish`, `node_modules` + `.bin`): what
 * copying or moving a folder's contents into that folder can create. Names protected anywhere are checked when made. */
const CHILD_NAMES = ("git gh fish systemd autostart nvim uv pnpm .bin bin sbin shims LaunchAgents LaunchDaemons init.d init.gradle "
  + "config config.toml credentials config.json env site-packages dist-packages hooks settings.json "
  + "settings.local.json tasks.json launch.json extensions.json mcp.json commands agents skills plugins").split(" ");
/** `judgeLocal(command, ANYWHERE)`: no folder is outside the project (only the protected files count). */
export const ANYWHERE = "*";
const WRITERS = set("cp mv ln install tee touch mkdir");
/** Where the line's later relative writes land. */
const ENTERS = set("cd pushd popd");
/** Programs that can write a file through an option or an argument (the rest of the local programs only read): their
 * options that name a file, a folder or a report are write targets (`--junitxml=`, `--outputFile f`, `-coverprofile`). */
const WRITE_CAPABLE = set("tsc eslint ruff mypy black pytest jest vitest gofmt gitleaks shellcheck actionlint go cargo npm pnpm yarn bun "
  + "make prettier git sort tree base64 xxd uniq mktemp node tee cp mv ln install mkdir touch sed");
const OUT_NAME_RE = /^-?-[A-Za-z0-9.-]*(?:out|report|junit|xml|cache|log-?file|dump|save|write|dest|target|basetemp|profile|trace|file|dir|path|prefix)[A-Za-z0-9.-]*$/i;
/** `--cov-report=xml:PATH`: a report type, then the file (not `C:\…`, one letter). */
const TYPED_VALUE_RE = /^[A-Za-z][A-Za-z0-9_-]+:([^]+)$/;
const FIND_WRITES = set("-fprint -fprint0 -fprintf -fls");
/** Options with those words that take a setting, not a file (`--output-format json`, `--report-level 2`). */
const NOT_A_FILE_RE = /format|level|style|mode|type|kind|colou?r|encoding|limit|max|min|only|size|count|name$/i;
/** Programs whose single-dash words are long options (`go test -coverprofile=c.out`). */
const SINGLE_DASH_LONG = set("go gitleaks actionlint gofmt");
/** Programs whose `-o FILE` (or `-oFILE`) is the file they write; elsewhere `-o` means something else (`grep -o`). */
const DASH_O_WRITES = set("sort go base64 tree git cargo tsc eslint ruff");
/** Programs whose plain arguments include the file they write: `uniq IN OUT`, `xxd [-r] IN OUT`, `mktemp TEMPLATE`. */
const WRITES_ARGS = set("uniq xxd mktemp");
/** Variables whose value isn't the agent's to choose: a write under one is judged by the rest of its path. */
const ENV_DIRS: [string, string][] = [["TMPDIR", "/tmp"], ["TMP", "/tmp"], ["TEMP", "/tmp"], ["RUNNER_TEMP", "/tmp"], ["PWD", "."], ["HOME", "~"]];
/** Where a write is not the project's and still harmless: temp folders, and the terminal. */
const TEMP_RE = /^\/(?:private\/)?(?:tmp|var\/tmp|var\/folders)(?:\/|$)|^\/dev\/(?:null|stdout|stderr|tty|fd\/[0-9]+)$/;
const OUT_RE = />{1,2}[|&]?[ \t]*([^ \t\r\n;|&()<>]+)/g;
const WRITES_RE = /\bopen[ \t]*\(|write_text|write_bytes|\.touch|\.mkdir|\.rename|\.replace|copy|move|symlink/;
const PLAIN_VALUE_RE = /^[A-Za-z0-9_./:@%+,=-]*$/; // one word, whatever IFS is by default

const winName = (part: string) => {
  for (;;) {
    const cut = part.replace(/::?\$[A-Za-z_]*$|[. ]+$/, "");
    if (cut === part) return part;
    part = cut;
  }
};

/** Characters a file system ignores in a name (HFS+: zero-width and direction marks, `.g\u200cit` is `.git`) or folds to
 *  ASCII where it ignores case (`ſ` is `s`, `ı` is `i`, the Kelvin sign is `k`), and fullwidth letters, which Windows
 *  maps to ASCII: git's own checks for `.git`. Other letters (`/Users/José`) name other files, and are judged as such. */
const FOLDS_RE = /[\u00ad\u034f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u017f\u0130\u0131\u212a\u212b\uff01-\uff5e]/;

/** Whether writing this file or folder changes what trusted programs run (see PROTECTED_RE). `fileTool`: the path
 * comes from a file tool, not a shell word, so a backslash separates folders (Windows) instead of escaping. */
export function protectedPath(path: string, fileTool = false): boolean {
  let p = fileTool || /^[A-Za-z]:\\/.test(path) ? path.replaceAll("\\", "/") : path.replace(/["'\\]/g, "");
  if (p.startsWith("file://")) p = p.slice(7);
  // Windows reads `.git.`, `.git ` and `.git::$INDEX_ALLOCATION` as `.git`, and `GIT~1` is a short name for it. A
  // name with a character the file system ignores or folds to ASCII (see FOLDS_RE) counts as protected.
  p = p.split("/").map((part) => (part === "." || part === ".." ? part : winName(part))).join("/");
  if (/(?:^|\/)[^/]*~[0-9]+(?:\/|$)/.test(p) || FOLDS_RE.test(p)) return true;
  if (/^(?:~[^/]*|\$HOME|\$\{HOME\})\//.test(p) && !/^(?:~[^/]*|\$HOME|\$\{HOME\})\/s?bin(?:\/|$)/i.test(p)) p = p.slice(p.indexOf("/") + 1);
  while (p.startsWith("./")) p = p.slice(2);
  return PROTECTED_RE.test(p);
}

/** A patch names its files in its text (Codex apply_patch, unified diffs), to the end of the line. */
export const PATCH_PATH_RE = /^(?:\*\*\* (?:Add|Update|Delete) File:|\*\*\* Move to:|\+\+\+ (?:b\/)?|--- (?:a\/)?)[ \t]*([^\t\r\n]*[^\t\r\n ])/gm;
/** Argument names that hold a file or folder; under another name, a value counts only if it looks like a path, and
 * never under a name for text (Edit's `new_string` may well read `.venv/`). */
const TEXT_KEY_RE = /string|content|text|body|message|code|data|source|description|comment|query/i;
const PATH_KEY_RE = /path|file|dest|target|dir|folder|uri|url|location|output|^out$|^new$|^new_?(?:name|location)$|^to$|^name$/i;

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
    return [...text.matchAll(PATCH_PATH_RE)].some((m) => protectedPath(m[1], true));
  }
  if (TEXT_KEY_RE.test(key) && !PATH_KEY_RE.test(key)) return false;
  if (PATH_KEY_RE.test(key) || (!/[ \t\r\n\f\v]/.test(text) && /^(?:[./~\\]|file:\/\/|[A-Za-z]:\\|[^:]*\/)/.test(text))) {
    return protectedPath(text, true);
  }
  return false;
}

/** The folder the shell is in while a line is judged (judgeLocal's `start`). */
let START = "";

/** Variables the line sets once, to one written-out word, as a command of its own (not `F=a cmd`, not inside `( )`),
 * before any use, and sets in no other way: their value is known. */
function setPaths(command: string, commands: { words: string[] }[]): [Map<string, string>, Set<string>] {
  const values = new Map<string, Set<string>>(), other = new Set<string>();
  for (const { words } of commands) {
    const pure = words.every((w) => ASSIGN_RE.test(w));
    for (const w of words) {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)=([^]*)$/.exec(w);
      if (m && pure && PLAIN_VALUE_RE.test(m[2])) {
        if (!values.has(m[1])) values.set(m[1], new Set());
        values.get(m[1])!.add(m[2]);
      } else if (m || /^[A-Za-z_][A-Za-z0-9_]*\+=/.test(w)) other.add(w.split("=", 1)[0].replace(/\+$/, ""));
      else if (NAME_RE.test(w)) other.add(w); // `read X`, `for X in`, `printf -v X`
    }
  }
  const known = new Map<string, string>();
  // An assignment counts only where the shell reads one: not `';F='` in quotes (their `=` is made plain here).
  const bare = mask(command, "=", true);
  for (const [name, v] of values) {
    if (v.size !== 1 || other.has(name)) { other.add(name); continue; }
    const assigned = bare === null ? undefined : [...bare.matchAll(ASSIGNED_RE)].find((m) => m[1] === name);
    const used = [...command.matchAll(VAR_REF_RE)].find((m) => (m[1] ?? m[2]) === name);
    if (assigned && (!used || used.index > assigned.index)) known.set(name, [...v][0]);
    else other.add(name);
  }
  return [known, other];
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

function putKnown(path: string, known: Map<string, string>, reset: Set<string> = new Set()): string {
  const values = new Map<string, string>([...ENV_DIRS.filter(([k]) => !reset.has(k)), ...known]);
  if (!values.size) return path;
  // Every reference, then the ones it knows: a whole name (`$HOMEX` is not `$HOME`), unknown ones left as they are.
  return path.replace(VAR_REF_RE,
    (m: string, a?: string, b?: string, c?: string) => values.get((a ?? b ?? c)!) ?? m);
}

/** `path` with `.`, `..` and repeated slashes worked out, as the file system reads them; `/` and `~` stay roots. */
function norm(path: string): string {
  const rooted = path.startsWith("/") || path.startsWith("~");
  const parts: string[] = [];
  path.split("/").forEach((part, i) => {
    if ((part === "" || part === ".") && !(i === 0 && part === "" && path.startsWith("/"))) return;
    if (part === "..") {
      if (parts.length && parts[parts.length - 1] !== ".." && !(parts.length === 1 && rooted)) parts.pop();
      else if (!rooted) parts.push("..");
      return;
    }
    parts.push(part);
  });
  if (path.startsWith("/")) return "/" + (parts.length && parts[0] === "" ? parts.slice(1) : parts).join("/");
  return parts.join("/") || ".";
}

const resolve = (base: string, path: string) =>
  path.startsWith("/") || path.startsWith("~") || !base ? norm(path) : norm(base.replace(/\/+$/, "") + "/" + path);

/** Whether a resolved path is outside the project (the agent's folder, `start`) and outside the temp folders. */
function outsideProject(path: string, start: string): boolean {
  if (start === ANYWHERE) return false;
  if (path.startsWith("~")) return true;
  if (path.startsWith("/")) {
    if (TEMP_RE.test(path)) return false;
    const root = start.startsWith("/") ? norm(start) : "";
    return !(root && (path === root || path.startsWith(root.replace(/\/+$/, "") + "/")));
  }
  return path === ".." || path.startsWith("../");
}

/** The files one command line could write, judged together: each must be a written-out path in the project or a temp
 * folder, and not one that decides what trusted programs run. */
class Writes {
  known: Map<string, string>;
  reset: Set<string>;
  globs: boolean;
  braces: boolean;
  bases: string[];
  start: string;
  constructor(command: string, commands: { words: string[] }[], start: string) {
    this.start = start;
    [this.known, this.reset] = setPaths(command, commands);
    const masked = mask(command, "<>");
    // The shell expands `*?[` and `{` only where they aren't quoted: `mkdir -p "app/[slug]"` names one folder.
    this.globs = masked === null || /[*?[]/.test(masked);
    this.braces = masked === null || masked.includes("{");
    this.bases = [start === ANYWHERE ? "" : start]; // the sentinel is no folder
  }
  dynamic(path: string): boolean {
    return /[$`\x01]/.test(path) || (this.globs && /[*?[]/.test(path)) || (this.braces && path.includes("{"));
  }
  unsafe(target: string): boolean {
    target = putKnown(target, this.known, this.reset);
    for (const p of this.braces ? braces(target) : [target]) {
      if (this.dynamic(p) || protectedPath(p)) return true;
      if (this.start !== ANYWHERE && !p.startsWith("/") && !p.startsWith("~") && norm(p).split("/")[0] === "..") return true; // above whichever folder it is written from
      for (const base of this.bases) {
        if (this.dynamic(base)) return true;
        const r = resolve(base, p);
        if (protectedPath(r) || outsideProject(r, this.start)) return true;
      }
    }
    return false;
  }
  /** `ln`'s target is not written, but a link to a protected folder, to one outside the project, or to a folder that
   *  holds protected files (`~/.config`, `node_modules`) makes a second name for them. */
  linkSource(source: string): boolean {
    return braces(putKnown(source, this.known, this.reset))
      .some((p) => this.dynamic(p) || protectedPath(p) || this.unsafe(p) || this.holdsProtected(p));
  }
  holdsProtected(folder: string): boolean {
    const f = folder.replace(/\/+$/, "") || "/";
    return CHILD_NAMES.some((n) => this.unsafe(f + "/" + n) && !protectedPath(n));
  }
  /** Copying or moving `source` into the folder `dest` creates `dest/<name>`: `mv fish ~/.config/`. */
  into(dest: string, source: string): boolean {
    const name = source.replace(/\/+$/, "").split("/").pop()!;
    const folder = dest.replace(/\/+$/, "");
    if (name && name !== "." && name !== ".." && !this.dynamic(name) && this.unsafe(folder + "/" + name)) return true;
    // Or its contents land there: `mv d .claude` when there is no .claude yet, `cp -T`, BSD `cp -R d/ dest`.
    return this.holdsProtected(dest);
  }
}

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
  if (!WRITE_CAPABLE.has(head) && head !== "find" && !/^python[0-9.]*$/.test(head)) return out;
  args.forEach((a, i) => {
    const eq = a.indexOf("="), name = eq < 0 ? a : a.slice(0, eq);
    const long = a.startsWith("--") || (SINGLE_DASH_LONG.has(head) && a.startsWith("-") && name.length > 2);
    if (long && OUT_NAME_RE.test(name) && !NOT_A_FILE_RE.test(name)) {
      const values = eq >= 0 ? [a.slice(eq + 1)] : args.slice(i + 1, i + 2).filter((n) => !n.startsWith("-"));
      out.push(...values, ...values.flatMap((v) => TYPED_VALUE_RE.exec(v)?.slice(1, 2) ?? []));
    } else if (DASH_O_WRITES.has(head) && a === "-o") out.push(...args.slice(i + 1, i + 2));
    else if (DASH_O_WRITES.has(head) && a.startsWith("-o") && !a.startsWith("--")) out.push(a.slice(2));
    else if ((head === "gitleaks" && a === "-r") || (head === "find" && FIND_WRITES.has(a))) out.push(...args.slice(i + 1, i + 2));
  });
  if (WRITES_ARGS.has(head)) out.push(...args.filter((a) => !a.startsWith("-")));
  return out;
}

/** The files `sed -i` edits: its plain words past the script (`-e S`, `-f F` or the first plain word). BSD sed reads a
 * word after `-i` as a backup suffix (`-i ''`, `-i .bak`) and GNU sed as the script: both readings count. */
function sedFiles(args: string[], bsd = true): string[] {
  const files: string[] = [];
  let script = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (["-e", "-f", "--expression", "--file"].includes(a)) { script = true; i++; continue; }
    if (/^(?:-[nErsuz]*[ef][^]+|--expression=[^]*|--file=[^]*)$/.test(a)) script = true;
    else if (bsd && a === "-i" && i + 1 < args.length && (args[i + 1] === "" || args[i + 1].startsWith("."))) {
      files.push(...sedFiles(args, false));
      i++;
    } else if (!a.startsWith("-") || a === "-") {
      if (script) files.push(a);
      else script = true;
    }
  }
  return files;
}

/** The folder git works in, from its `-C` options (each relative to the one before). */
function gitDir(args: string[]): string {
  let here = "";
  for (let i = 0; i < args.length && args[i].startsWith("-"); i += args[i] === "-C" || args[i] === "-c" ? 2 : 1) {
    if (args[i] === "-C" && i + 1 < args.length) {
      const d = args[i + 1];
      here = !here || d.startsWith("/") || d.startsWith("~") ? d : here.replace(/\/+$/, "") + "/" + d;
    }
  }
  return here;
}

/** git's arguments past its own options (`-C dir`, `-c name=value`, `--no-pager`). */
function gitRest(args: string[]): string[] {
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) i += args[i] === "-C" || args[i] === "-c" ? 2 : 1;
  return args.slice(i);
}

/** The text of every `$(…)` and `` `…` `` the shell runs (a redirect in one writes a file too): where the mask marks
 * one, and anywhere in a line with an unquoted heredoc, whose body the shell expands. */
function substitutions(command: string): string[] {
  const masked = mask(command, "", true);
  if (masked === null || masked.length !== command.length || /<<-?[ \t]*[^'"\\ \t<]/.test(command)) return rawSubstitutions(command);
  const out: string[] = [];
  let i = 0;
  const n = masked.length;
  while (i < n - 1) {
    if ((masked[i] === "$" || masked[i] === "\x01") && masked[i + 1] === "_") {
      let j = i + 1;
      while (j < n && masked[j] === "_") j++;
      const piece = command.slice(i, j);
      if (piece.startsWith("$(") && piece.endsWith(")")) out.push(piece.slice(2, -1));
      else if (piece.startsWith("`") && piece.endsWith("`")) out.push(piece.slice(1, -1));
      i = j;
    } else i++;
  }
  return out;
}

function rawSubstitutions(command: string): string[] {
  const out: string[] = [];
  let i = 0;
  const n = command.length;
  while (i < n) {
    if (command.startsWith("$(", i) && !command.startsWith("$((", i)) {
      const j = rawClose(command, i + 2);
      out.push(command.slice(i + 2, j - 1));
      i = j;
    } else if (command[i] === "`") {
      const j = command.indexOf("`", i + 1);
      if (j < 0) break;
      out.push(command.slice(i + 1, j));
      i = j + 1;
    } else i++;
  }
  return out;
}

/** Past the `)` that closes a `$(` whose body starts at j, skipping quoted text; the line's end if none. */
function rawClose(command: string, j: number): number {
  let depth = 1;
  const n = command.length;
  while (j < n && depth) {
    const c = command[j];
    if (c === "'" || c === '"') {
      const k = command.indexOf(c, j + 1);
      j = k < 0 ? n : k + 1;
      continue;
    }
    if (c === "(") depth++;
    else if (c === ")") depth--;
    j++;
  }
  return j;
}

/** Redirect targets: the line's own, and those in every substitution it runs, however deep. Past a budget of work the
 *  answer is a target that is never safe (`$`), not a partial list. */
function redirects(command: string): string[] {
  const found: string[] = [];
  const todo = [command], seen = new Set<string>();
  let work = 0;
  while (todo.length) {
    const line = todo.pop()!;
    if (seen.has(line)) continue;
    seen.add(line);
    work += line.length;
    if (seen.size > 256 || work > 8 * command.length + 4096) return [...found, "$"];
    const text = mask(line, "<>") ?? line;
    found.push(...[...text.matchAll(OUT_RE)].map((m) => m[1]).filter((t) => t !== "/dev/null" && t !== "-" && !/^[0-9]+$/.test(t)));
    todo.push(...substitutions(line)); // their text is masked away above
  }
  return found;
}

/** Whether inline code may write a file it doesn't name in writing, or names a protected one. */
/** Whether inline code may write a file it doesn't name in writing, or names a protected one. A writer that isn't
 *  called where it is named (`o = open`, `io.FileIO`) can't be followed: its file is never known. */
const protectedIn = (code: string) => HIDDEN_WRITER_RE.test(code.replace(PY_TEXT_RE, "''"))
  || (WRITES_RE.test(code) && (LOOSE_PROTECTED_RE.test(code) || !writtenPathsOk(code)));
const HIDDEN_WRITER_RE = /FileIO|\bopen\b(?![ \t]*\()/;
/** Python's strings (also triple-quoted, with escapes) and comments: text, not code. */
const PY_TEXT_RE = /'''[\s\S]*?'''|"""[\s\S]*?"""|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|#[^\n]*/g;

/** Calls that write a file, and where the file's name is: the first argument, or the object the method is called on. */
const PY_WRITE_CALL_RE = new RegExp("\\b(open|io\\.open|os\\.open|codecs\\.open|os\\.(?:rename|replace|renames|link|symlink|makedirs|mkdir|mkfifo|truncate)"
  + "|shutil\\.(?:copy[A-Za-z0-9_]*|move))[ \\t]*\\("
  + "|\\.(write_text|write_bytes|touch|mkdir|rename|replace|symlink_to|hardlink_to|open)[ \\t]*\\(", "g");
const PY_STR = `[rR]?(?:'([^'\\\\\\n]*)'|"([^"\\\\\\n]*)")`;
const PY_NAMED_RE = new RegExp(`^(?:(?:pathlib\\.)?Path[ \\t]*\\()?[ \\t]*${PY_STR}[ \\t]*\\)?$`);

/** The top-level arguments of the call whose `(` is at code[i]. */
function pyArgs(code: string, i: number): string[] {
  let depth = 0, j = i, start = i + 1;
  const args: string[] = [];
  while (j < code.length) {
    const c = code[j];
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) {
      depth--;
      if (depth === 0) { args.push(code.slice(start, j).trim()); return args; }
    } else if (c === "," && depth === 1) { args.push(code.slice(start, j).trim()); start = j + 1; }
    else if (c === "'" || c === '"') {
      const k = code.indexOf(c, j + 1);
      j = k > 0 ? k : code.length;
    }
    j++;
  }
  return args;
}

const pyTrim = (s: string) => s.replace(/^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g, "");

/** Every file the code writes is named by a string written out in it (or a name set once to one, or a `Path('…')`),
 * and is one the shell rules would let a command write: no name built at run time. */
function writtenPathsOk(code: string): boolean {
  const literal = new Map<string, string>(), counts = new Map<string, number>();
  const statements = code.replaceAll("\r", "\n").replaceAll(";", "\n"); // `p="a.md"; s=open(p).read()`: one statement each
  for (const m of statements.matchAll(/^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=(?!=)[ \t]*([^\n]+?)[ \t]*$/gm)) {
    counts.set(m[1], (counts.get(m[1]) ?? 0) + 1);
    const v = PY_NAMED_RE.exec(m[2]);
    if (v) literal.set(m[1], v[1] ?? v[2]);
  }
  for (const m of code.matchAll(/\b(?:for|as|global|nonlocal)[ \t]+([A-Za-z_][A-Za-z0-9_]*)|\b([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:[-+*/%|&^]|:)=/g)) {
    const name = m[1] ?? m[2];
    counts.set(name, (counts.get(name) ?? 0) + 2);
  }
  const named = (expr: string): string | null => {
    expr = pyTrim(expr);
    const m = PY_NAMED_RE.exec(expr);
    if (m) return m[1] ?? m[2];
    if (NAME_RE.test(expr) && counts.get(expr) === 1 && literal.has(expr)) return literal.get(expr)!;
    return null;
  };
  for (const m of code.matchAll(PY_WRITE_CALL_RE)) {
    const args = pyArgs(code, m.index + m[0].length - 1);
    let paths: string[];
    if (m[1]) { // a function: the file is its first argument (both, for a copy or a move)
      if (["open", "io.open", "codecs.open"].includes(m[1])) {
        const mode = args.length > 1 ? args[1] : "'r'";
        if (/^(?:mode[ \t]*=[ \t]*)?[rR]?['"][rbt]*['"]$/.test(mode)) continue; // reading
      }
      paths = ["shutil.", "os.rename", "os.replace", "os.link", "os.symlink"].some((p) => m[1].startsWith(p)) ? args.slice(0, 2) : args.slice(0, 1);
    } else { // a method: the file is what it is called on (`Path('a').write_text`, `p.write_text`)
      if (m[2] === "replace" && args.length > 1) continue; // `str.replace(old, new)`, not `Path.replace(target)`
      if (m[2] === "open" && args.length && /^(?:mode[ \t]*=[ \t]*)?['"][rbt]*['"]$/.test(args[0])) continue;
      const receiver = /((?:(?:pathlib\.)?Path[ \t]*\([^()]*\))|[A-Za-z_][A-Za-z0-9_]*)[ \t]*\.$/.exec(code.slice(0, m.index + 1));
      paths = [receiver ? receiver[1] : "?"];
      if (["rename", "replace", "symlink_to", "hardlink_to"].includes(m[2]) && args.length) paths.push(args[0]);
    }
    for (const expr of paths.length ? paths : ["?"]) {
      const name = named(expr);
      if (name === null || protectedPath(name) || outsideProject(norm(name), START)) return false;
    }
  }
  return true;
}

/** Whether the line may write a file outside the project, a protected one, or one it doesn't name in writing. */
function writesProtected(command: string, commands: { words: string[] }[], start = ""): boolean {
  const w = new Writes(command, commands, start);
  const targets = redirects(command);
  let writes = targets.length > 0;
  for (const { words } of commands) {
    const [head, args] = headOf(words);
    if (head === "sed" && args.some((a) => /^(?:-[nErsuz]*i[^]*|--in-place[^]*)$/.test(a))) {
      targets.push(...sedFiles(args));
      writes = true;
      continue;
    }
    if (ENTERS.has(head)) {
      let folders = args.filter((a) => a && (a === "-" || !a.startsWith("-")));
      if (head === "popd" || (head === "pushd" && !folders.length) || folders[0] === "-") folders = ["$OLDPWD"]; // the folder before: not known here
      else if (head === "cd" && !folders.length) folders = ["~"];
      for (let a of folders.slice(0, 1)) {
        a = putKnown(a, w.known, w.reset);
        const last = w.bases[w.bases.length - 1];
        w.bases.push(w.dynamic(a) || w.dynamic(last) ? "$" + a : resolve(last, a));
      }
      continue;
    }
    let found = outTargets(head, args);
    if (head === "git") {
      const rest = gitRest(args).filter((a) => !a.startsWith("-"));
      if (rest[0] === "mv" || rest[0] === "worktree") { // `git -C ../other worktree add wt` writes ../other/wt
        const here = gitDir(args);
        found.push(...rest.slice(1).map((t) => (!here || t.startsWith("/") || t.startsWith("~") ? t : here + "/" + t)));
      }
    }
    if (WRITERS.has(head)) {
      const plain: string[] = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a.startsWith("--")) {
          const eq = a.indexOf("="), name = eq < 0 ? a : a.slice(0, eq);
          if (eq >= 0) found.push(a.slice(eq + 1));
          else if (name.length > 3 && "--target-directory".startsWith(name) && i + 1 < args.length) found.push(args[++i]);
        } else if (a.startsWith("-") && a !== "-") {
          found.push(a.slice(2)); // `cp -t.git/hooks f`: the value of an attached short option
          if (a === "-t" && i + 1 < args.length) found.push(args[++i]);
        } else plain.push(a);
      }
      if (head === "ln") {
        if (plain.slice(0, -1).some((s) => w.linkSource(s))) return true;
        found.push(...(plain.length > 1 ? plain.slice(-1) : plain));
      } else if (["cp", "mv", "install"].includes(head) && plain.length > 1) {
        const dest = plain[plain.length - 1];
        found.push(dest);
        if (plain.slice(0, -1).some((s) => braces(s).some((p) => protectedPath(p)))) return true; // `mv .git/config x`
        if (plain.slice(0, -1).some((s) => w.into(dest, s))) return true;
      } else found.push(...plain);
    }
    found = found.filter((t) => t && t !== "-");
    writes = writes || found.length > 0 || WRITERS.has(head) || /^python[0-9.]*$/.test(head);
    if (found.some((t) => w.unsafe(t))) return true;
  }
  if (targets.some((t) => w.unsafe(t))) return true;
  // A program that names its own files (inline Python, a build) writes where the line has gone.
  return writes && w.bases.slice(1).some((b) => w.dynamic(b) || protectedPath(b) || outsideProject(b, start));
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
    if (!(++names === 1 ? /^[A-Za-z0-9][A-Za-z0-9_-]*$/ : /^\+?[A-Za-z0-9][A-Za-z0-9_./*:-]*$/).test(a)) return false;
    return names === 1 || !/(?:^|[/:+])(?:pull|pull-requests|merge-requests|pr|changes)\//i.test(a); // someone else's change (`pull/123/head`)
  });
}

/** A pull, or a fetch or ls-remote that names more than the remote: `git fetch -q origin` sends nothing chosen. */
function gitReachesOut(args: string[]): boolean {
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) i += args[i] === "-C" || args[i] === "-c" ? 2 : 1;
  const sub = args[i] ?? "", rest = args.slice(i + 1);
  return sub === "pull" || ((sub === "fetch" || sub === "ls-remote") && rest.filter((a) => !a.startsWith("-")).length > 1);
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
    case "init": { // only these: git takes shortened options (`--b` is `--bare`, whose hooks would be obeyed)
      for (let k = 0; k < rest.length; k++) {
        if (rest[k] === "-b" || rest[k] === "--initial-branch") k++;
        else if (!(rest[k] === "-q" || rest[k] === "--quiet" || rest[k].startsWith("--initial-branch=") || !rest[k].startsWith("-"))) return false;
      }
      return true;
    }
    case "rm": { // `-f` throws away uncommitted changes, `-r` whole folders: asked about, as `rm -rf` is
      const keep = rest.includes("--cached"); // only the index changes: `git rm -r --cached build` keeps the files
      return rest.every((a) => !a.startsWith("-") || ["--cached", "-n", "--dry-run", "-q", "--quiet", "--ignore-unmatch", "--"].includes(a)
        || (keep && /^(?:-[rfnq]+|--force|--recursive)$/.test(a)));
    }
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
      // Only these: `set -k` makes `NAME=value` anywhere on a line an environment variable for the command.
      return args.every((a) => /^(?:[-+][eEuxvfCo]+|pipefail|errexit|nounset|xtrace|noglob|noclobber)$/.test(a)) ? "local" : null;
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
  // A nameref (`declare -n G=GIT_CONFIG_GLOBAL`) sets the variable it names.
  if (["declare", "typeset", "local"].includes(head) && args.some((a) => /^[-+][A-Za-z]*n[A-Za-z]*$/.test(a))) return null;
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
  else if (head === "git") {
    ok = git(args);
    // Its arguments reach the server (a pull also changes the files): where the session has read outside content, a
    // person sees it first (the secret checks see it everywhere).
    if (ok && gitReachesOut(args)) return START === ANYWHERE ? "read" : null;
  }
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

/** "local" when every command is ordinary local work, "read" when some only read from GitHub, else null. `start`: the
 * folder the shell is in, the project (a write outside it, or a temp folder, is not local work). */
export function judgeLocal(command: string, start = ""): "local" | "read" | null {
  const key = start + "\0" + command;
  if (judged.has(key)) return judged.get(key)!;
  const before = START;
  START = start;
  let verdict: "local" | "read" | null;
  try {
    verdict = command.length > SHELL_MAX_LEN ? null : judgeUncached(command, start);
  } finally {
    START = before;
  }
  if (judged.size >= 64) judged.delete(judged.keys().next().value!);
  judged.set(key, verdict);
  return verdict;
}

function judgeUncached(command: string, start: string): "local" | "read" | null {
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
  if (expandedOption(command) || writesProtected(command, commands, start)) return null;
  let found: "local" | "read" = "local";
  for (const c of commands) {
    const verdict = judge(c.words, unseen ? [] : c.stdin, verbatim);
    if (!verdict) return null;
    if (verdict === "read") found = "read";
  }
  return found;
}
