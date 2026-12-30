/**
 * Commands that delete or overwrite a lot at once, and are asked about even in a clean session.
 *
 * Reads a shell command the way a shell would (quotes, heredocs, substitutions, wrappers such as `sudo`), so a command
 * that only MENTIONS a delete (a commit message, a search, a README) is left alone. Mirrors local/destructive.py rule
 * for rule; shared cases in xtrom-engine/catastrophic_cases.json. This catches accidents, not a determined attacker: a
 * delete inside a script, a file the command reads, or an interpreter's code can't be seen here.
 */

/** A command: its words, the heredoc/here-string text it reads, and the command piped into it. */
interface Cmd { words: string[]; stdin: string[]; from: Cmd | null }
/** [rule id for the local audit log, what to tell the person] */
export type Hit = [rule: string, what: string];

const set = (words: string): Set<string> => new Set(words.split(" "));
const MAX_DEPTH = 4;
const PLAIN_RE = /[A-Za-z0-9_./:=@%+,~^*?\[\]!-]+/y;
const TARGETS = set("/ /* ~ ~/ ~/* $HOME $HOME/ $HOME/* ${HOME} ${HOME}/ ${HOME}/* . ./ ./* .. ../ * "
  + "/Users /home /root /etc /usr /var /opt /System");
/** `$'…'` escapes; one that names a character by its code is marked with a NUL, not decoded. */
const ANSI: Record<string, string | undefined> = { n: "\n", t: "\t", r: "\r", "\\": "\\", "'": "'", '"': '"' };
const RESERVED = set("{ } ! if then elif else do while until");
/** Wrappers that run the command after them, with their options that take a value. */
const WRAPPERS = new Map(Object.entries({
  sudo: "-u -g -h -p -C -T -U -r -t -D -R --user --group --host --prompt --chdir",
  doas: "-u -C",
  nohup: "",
  time: "-f -o",
  command: "",
  exec: "-a",
  env: "-u -C --unset --chdir",
  nice: "-n",
  ionice: "-c -n",
  timeout: "-s -k --signal --kill-after",
  stdbuf: "-i -o -e",
  caffeinate: "-t -w",
  xargs: "-n -I -P -L -d -s -a -E",
}).map(([k, v]) => [k, set(v)] as const));
const SHELLS = set("sh bash zsh dash ksh fish su");
const SHELL_C_RE = /^-[A-Za-z]*c[A-Za-z]*$/;
const SSH_VALUED = set("-i -p -l -o -F -J -L -R -D -W -b -c -E -e -I -m -O -Q -S -w -B");
const RUNNER_VALUED = set("-p --package -c --call");
const TEXT_TOOLS = set("echo printf cat");
const PROTECTED_REF_RE = /^\+?(HEAD:)?(refs\/heads\/)?(main|master)$|:(refs\/heads\/)?(main|master)$/;
const SQL_DESTROY_RE = /\b(drop[ \t\r\n]+(table|database|schema)|truncate[ \t\r\n]+table)\b/i;
const SQL_CLIENTS = set("psql mysql mariadb sqlite3");

// Infrastructure and database CLIs whose delete commands take a whole resource (and often its backups) with them.
// Each pattern is the command's words in order: `a|b` is either, `*` is any one word.
const PACKAGES = new Map([["aws-cdk", "cdk"], ["@railway/cli", "railway"]]);
const DESTROY = new Map(Object.entries({
  terraform: ["destroy"],
  tofu: ["destroy"],
  terragrunt: ["destroy", "run-all|run destroy", "stack run destroy"],
  pulumi: ["destroy"],
  cdk: ["destroy"],
  railway: ["volume|service|environment|project delete"],
  fly: ["app|apps|volume|volumes|machine|machines|mpg|postgres destroy"],
  flyctl: ["app|apps|volume|volumes|machine|machines|mpg|postgres destroy"],
  heroku: ["apps:destroy|pg:reset|addons:destroy"],
  supabase: ["projects|branches delete"],
  neon: ["projects|branches|databases delete"],
  neonctl: ["projects|branches|databases delete"],
  pscale: ["database|branch delete"],
  turso: ["db|group destroy"],
  doctl: ["databases|projects|apps delete", "compute|kubernetes * delete"],
  wrangler: ["d1 delete", "r2 bucket delete", "kv namespace delete"],
  kubectl: ["delete ns|namespace|namespaces|pv|pvc|persistentvolume|persistentvolumes|persistentvolumeclaim"
    + "|persistentvolumeclaims"],
  aws: [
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
  gcloud: [
    "projects delete",
    "sql instances|databases delete",
    "container clusters delete",
    "compute disks delete",
    "storage buckets delete",
  ],
  az: [
    "group|aks|disk delete",
    "storage account delete",
    "sql server|db|mi delete",
    "mysql|postgres server|flexible-server delete",
    "cosmosdb delete",
  ],
  gh: ["repo delete"],
}));

const HTTP = set("curl wget http https xh xhs invoke-restmethod invoke-webrequest irm iwr");
const PS_HTTP = set("invoke-restmethod invoke-webrequest irm iwr");
/** Short options that take a value, and the ones whose value matters here. */
const SHORT_VALUED: Record<string, string> = {
  curl: "AbcCdDeEFHhKmoPQrtTuUwxXyYz",
  wget: "OoUePtTQwaiBARDIXl",
  http: "aAops",
  gh: "XfFHqtp",
};
const SHORT_NAMES: Record<string, Record<string, string>> = {
  curl: { X: "request", H: "header", d: "data", F: "form", x: "proxy", K: "config" },
  wget: { i: "config" },
  http: {},
  gh: { X: "request", H: "header", f: "data", F: "data" },
};
const LONG_VALUED = set("request method header data data-raw data-binary data-urlencode data-ascii json form form-string "
  + "url-query body-data post-data field raw-field url user user-agent referer cookie cookie-jar output output-document "
  + "proxy preproxy proxy-user noproxy connect-timeout max-time retry retry-delay retry-max-time cacert capath cert "
  + "cert-type key key-type pass resolve connect-to unix-socket write-out config upload-file oauth2-bearer interface "
  + "aws-sigv4 limit-rate dump-header max-redirs range input jq template hostname cache preview auth auth-type session "
  + "timeout tries wait");
const DATA = set("data data-raw data-binary data-urlencode data-ascii json form form-string url-query body-data post-data "
  + "field raw-field");
const REROUTED = set("proxy preproxy resolve connect-to unix-socket config");
const PS_SWITCHES = set("-usebasicparsing -skipcertificatecheck -usedefaultcredentials -disablekeepalive -passthru "
  + "-allowunencryptedauthentication -skiphttperrorcheck -skipheadervalidation -verbose -noproxy");
const OVERRIDE_RE = /^x-(?:http-method(?:-override)?|method-override)[ \t]*:[ \t]*delete[ \t]*$/i;
const LOCAL_RE = /^(?:localhost|[a-z0-9.-]+\.localhost|127(?:\.[0-9]{1,3}){3}|0\.0\.0\.0|\[::1\]|host\.docker\.internal)$/;
const PRIVATE_RE = new RegExp("^(?:[a-z0-9.-]+\\.test|10(?:\\.[0-9]{1,3}){3}|192\\.168(?:\\.[0-9]{1,3}){2}"
  + "|172\\.(?:1[6-9]|2[0-9]|3[01])(?:\\.[0-9]{1,3}){2})$");
const MUTATION_RE = /(?<![A-Za-z0-9_])mutation(?![A-Za-z0-9_])/;
const VERB = "(?:[Dd]elete|[Dd]estroy|[Pp]urge|[Ww]ipe|[Dd]rop)";
const GRAPHQL_DELETE_RE = new RegExp(
  `(?<![A-Za-z0-9_$.])(?:(?:(?:bulk|batch|force|hard)_?)?${VERB}(?:[A-Z_][A-Za-z0-9_]{0,60})?`
  + "|[A-Za-z][A-Za-z0-9_]{0,60}(?:Delete|Destroy|Purge|Wipe|Drop|_delete|_destroy)(?:Many|All|Bulk|ById)?)"
  + "[ \\t\\r\\n]{0,20}[({]");

// ---------------------------------------------------------------- reading the command

/** The unescaped backtick at or after i, or -1. */
export function tick(src: string, i: number): number {
  while (i < src.length) {
    if (src[i] === "\\") i += 2;
    else if (src[i] === "`") return i;
    else i++;
  }
  return -1;
}

/** The bracket that closes the group whose content starts at i, or -1. */
export function closing(src: string, i: number, ps: boolean, close: string, level: number): number {
  if (level > 16) return -1;
  const opened = close === ")" ? "(" : "{", esc = ps ? "`" : "\\";
  let count = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === esc) i += 2;
    else if (c === "'") {
      i = src.indexOf("'", i + 1) + 1;
      if (i === 0) return -1;
    } else if (c === '"') {
      i = skipDouble(src, i + 1, ps, level + 1);
      if (i < 0) return -1;
    } else if (c === close) {
      if (count === 0) return i;
      count--;
      i++;
    } else {
      if (c === opened) count++;
      i++;
    }
  }
  return -1;
}

function skipDouble(src: string, i: number, ps: boolean, level: number): number {
  const esc = ps ? "`" : "\\";
  while (i < src.length) {
    const c = src[i];
    if (c === esc) i += 2;
    else if (c === '"') return i + 1;
    else if (c === "$" && src[i + 1] === "(") {
      i = closing(src, i + 2, ps, ")", level + 1) + 1;
      if (i === 0) return -1;
    } else if (c === "`") {
      i = tick(src, i + 1) + 1;
      if (i === 0) return -1;
    } else i++;
  }
  return -1;
}

/** Text of a double-quoted string (or an expanding heredoc) from i; the commands it runs are added to `out`. */
function double(src: string, i: number, ps: boolean, depth: number, out: Cmd[], heredoc: boolean): [string, number] | null {
  const esc = ps ? "`" : "\\", text: string[] = [];
  while (i < src.length) {
    const c = src[i], nxt = src[i + 1] ?? "";
    if (c === esc && nxt) {
      if (ps || '"\\$`'.includes(nxt)) text.push(nxt);
      else if (nxt !== "\n") text.push(c + nxt);
      i += 2;
    } else if (c === '"' && !heredoc) {
      if (!(ps && nxt === '"')) return [text.join(""), i + 1];
      text.push('"');
      i += 2;
    } else if ((c === "$" && nxt === "(") || (c === "`" && !ps)) {
      const j = substitution(src, i, ps, depth, out);
      if (j < 0) return null;
      text.push(src.slice(i, j));
      i = j;
    } else {
      text.push(c);
      i++;
    }
  }
  return heredoc ? [text.join(""), i] : null;
}

/** Read `$(…)` or a backtick pair at i, adding its commands to `out`. The index after it, or -1. */
function substitution(src: string, i: number, ps: boolean, depth: number, out: Cmd[]): number {
  const backtick = src[i] === "`";
  const j = backtick ? tick(src, i + 1) : closing(src, i + 2, ps, ")", 0);
  if (j < 0) return -1;
  const nested = commands(backtick ? src.slice(i + 1, j).replaceAll("\\`", "`") : src.slice(i + 2, j), ps, depth + 1);
  if (!nested) return -1;
  for (const c of nested) out.push(c);
  return j + 1;
}

const newCmd = (from: Cmd | null = null): Cmd => ({ words: [], stdin: [], from });

/** The simple commands in a shell command line, or null when it doesn't parse (unbalanced, or nested too deep). */
function commands(src: string, ps: boolean, depth: number): Cmd[] | null {
  if (depth > MAX_DEPTH) return null;
  const out: Cmd[] = [], esc = ps ? "`" : "\\", n = src.length;
  let cur = newCmd(), buf: string[] = [], inWord = false, i = 0;
  let skip: "" | "drop" | "here" = ""; // what the next word is: a redirect's file, or a here-string
  let heredocs: { owner: Cmd; delim: string; dash: boolean; expand: boolean }[] = [];

  const endWord = () => {
    if (!inWord) return;
    const word = buf.join("");
    buf = [];
    inWord = false;
    if (skip === "here") cur.stdin.push(word);
    else if (!skip) cur.words.push(word);
    skip = "";
  };
  const endCommand = () => {
    endWord();
    skip = "";
    if (cur.words.length) out.push(cur);
    cur = newCmd();
  };

  while (i < n) {
    PLAIN_RE.lastIndex = i;
    const plain = PLAIN_RE.exec(src);
    if (plain) {
      buf.push(plain[0]);
      inWord = true;
      i += plain[0].length;
      continue;
    }
    const c = src[i], nxt = src[i + 1] ?? "";
    if (c === esc) {
      if (nxt === "\n") i += 2;
      else if (src.startsWith("\r\n", i + 1)) i += 3;
      else {
        buf.push(nxt);
        inWord = true;
        i += 2;
      }
    } else if (c === "'") {
      const j = src.indexOf("'", i + 1);
      if (j < 0) return null;
      buf.push(src.slice(i + 1, j));
      inWord = true;
      i = j + 1;
    } else if (c === "$" && nxt === "'" && !ps) {
      i += 2;
      while (i < n && src[i] !== "'") {
        if (src[i] === "\\" && i + 1 < n) {
          i++;
          buf.push(ANSI[src[i]] ?? "\0" + src[i]);
        } else buf.push(src[i]);
        i++;
      }
      if (i >= n) return null;
      inWord = true;
      i++;
    } else if (c === '"' || (c === "$" && nxt === '"' && !ps)) {
      const quoted = double(src, i + (c === '"' ? 1 : 2), ps, depth, out, false);
      if (!quoted) return null;
      buf.push(quoted[0]);
      inWord = true;
      i = quoted[1];
    } else if ((c === "$" && nxt === "(") || c === "`") {
      const j = substitution(src, i, ps, depth, out);
      if (j < 0) return null;
      buf.push(src.slice(i, j));
      inWord = true;
      i = j;
    } else if (ps && (c === "(" || c === "{")) { // PowerShell groups and script blocks are values: read inside, keep the command whole
      const j = closing(src, i + 1, ps, c === "(" ? ")" : "}", 0);
      const nested = j >= 0 ? commands(src.slice(i + 1, j), ps, depth + 1) : null;
      if (!nested) return null;
      for (const x of nested) out.push(x);
      buf.push(src.slice(i, j + 1));
      inWord = true;
      i = j + 1;
    } else if (c === "#" && !inWord) {
      const j = src.indexOf("\n", i);
      i = j < 0 ? n : j;
    } else if (c === " " || c === "\t" || c === "\r") {
      endWord();
      i++;
    } else if (c === "\n") {
      endCommand();
      i++;
      for (const h of heredocs) {
        const lines: string[] = [];
        while (i < n) {
          let j = src.indexOf("\n", i);
          if (j < 0) j = n;
          const line = src.slice(i, j).replace(/(?<!\r)\r+$/, "");
          i = j + 1;
          if ((h.dash ? line.replace(/^\t+/, "") : line) === h.delim) break;
          lines.push(line);
        }
        const text = lines.join("\n");
        h.owner.stdin.push(text);
        if (h.expand && !double(text, 0, ps, depth, out, true)) return null;
      }
      heredocs = [];
    } else if (c === "&" && nxt === ">" && !ps) i++;
    else if (c === "|") {
      endCommand();
      if (nxt === "|") i += 2;
      else {
        cur = newCmd(out.at(-1) ?? null);
        i++;
      }
    } else if (";&()".includes(c)) {
      endCommand();
      i++;
    } else if (c === "<" || c === ">") {
      if (inWord && buf.every((part) => /^[0-9]*$/.test(part))) { // `2>`: a file descriptor
        buf = [];
        inWord = false;
      }
      endWord();
      if (src.startsWith("<<<", i)) {
        skip = "here";
        i += 3;
      } else if (src.startsWith("<<", i) && !ps) {
        i += 2;
        const dash = src[i] === "-";
        if (dash) i++;
        while (i < n && (src[i] === " " || src[i] === "\t")) i++;
        let j = i;
        while (j < n && !" \t\r\n;&|<>()".includes(src[j])) j++;
        const word = src.slice(i, j), delim = word.replace(/['"\\]/g, "");
        heredocs.push({ owner: cur, delim, dash, expand: delim === word });
        i = j;
      } else {
        skip = "drop";
        i++;
        while (i < n && ">|&".includes(src[i])) i++;
      }
    } else {
      buf.push(c);
      inWord = true;
      i++;
    }
  }
  endCommand();
  return out;
}

/** `chars` off both ends of a word. */
function strip(word: string, chars: string): string {
  let a = 0, b = word.length;
  while (a < b && chars.includes(word[a])) a++;
  while (b > a && chars.includes(word[b - 1])) b--;
  return word.slice(a, b);
}

/** For a command line that doesn't parse: split at every separator, quoted or not, so nothing is let off. */
function rough(src: string): Cmd[] {
  return src.split(/[;&|\n()`]+/).map((seg) => ({
    ...newCmd(), words: seg.split(/[ \t\r]+/).map((t) => strip(t, "'\"")).filter(Boolean),
  })).filter((c) => c.words.length);
}

// ---------------------------------------------------------------- judging one command

function base(word: string): string {
  const name = word.split(/[/\\]/).at(-1)!.toLowerCase();
  return name.endsWith(".exe") ? name.slice(0, -4) : name;
}

function pastOptions(words: string[], i: number, valued: Set<string>): number {
  while (i < words.length && words[i].startsWith("-")) {
    i++;
    if (words[i - 1] === "--") break;
    if (valued.has(words[i - 1])) i++;
  }
  return i;
}

/** The command itself, past assignments, `if`/`do`/`{` and wrappers such as `sudo -u deploy` or `timeout 60`. */
function unwrap(words: string[]): string[] {
  let i = 0;
  while (i < words.length) {
    const name = base(words[i]), valued = WRAPPERS.get(name);
    if (RESERVED.has(words[i]) || (words[i].includes("=") && !words[i].startsWith("-"))) i++;
    else if (valued) {
      if (name === "command" && (words[i + 1] === "-v" || words[i + 1] === "-V")) return []; // only looks the command up
      i = pastOptions(words, i + 1, valued) + (name === "timeout" ? 1 : 0);
    } else break;
  }
  return words.slice(i);
}

/** What a package runner runs (`npx cdk@2 destroy`, `pnpm dlx cdk destroy`), or null when it isn't one. */
function packaged(words: string[]): string[] | null {
  const name = base(words[0]);
  let i = 1;
  if (["pnpm", "yarn", "npm", "bun"].includes(name)) {
    if (["dlx", "exec", "x"].includes(words[1])) i = 2;
    else if (name !== "pnpm" && name !== "yarn") return null;
  } else if (!["npx", "bunx", "pnpx"].includes(name)) return null;
  i = pastOptions(words, i, RUNNER_VALUED);
  if (i >= words.length) return [];
  const tool = words[i].slice(0, 1) + words[i].slice(1).split("@")[0];
  return [PACKAGES.get(tool) ?? tool, ...words.slice(i + 1)];
}

/** Whether the arguments are this subcommand. Options are skipped, with the value one may take. */
function follows(pattern: string, args: string[], kinds: boolean): boolean {
  const want = pattern.split(" ");
  let k = 0, value = false;
  for (const a of args) {
    if (a.startsWith("-")) {
      value = a !== "--" && !a.includes("=");
      continue;
    }
    const names = kinds && k ? [a, ...a.split(",").map((p) => p.split("/")[0])] : [a];
    if (want[k] === "*" || names.some((x) => want[k].split("|").includes(x))) {
      k++;
      value = false;
      if (k === want.length) return true;
    } else if (!value) return false;
    else value = false;
  }
  return false;
}

function infra(name: string, args: string[]): Hit | null {
  if (name === "dropdb") return args.includes("--help") ? null : ["database_cli", "dropdb"]; // its -h is the host
  const patterns = DESTROY.get(name);
  if (!patterns || args.some((a) => a === "--help" || a === "-help" || a === "-h")
    || args[0] === "help" || args.at(-1) === "help") return null;
  if (name === "kubectl" || name === "aws") {
    const dry = args.filter((a) => a === "--dry-run" || a === "--dryrun" || a.startsWith("--dry-run="));
    if (dry.length && !dry.includes("--dry-run=none") && !dry.includes("--dry-run=false")) return null;
  }
  if (name === "gcloud" && (args[0] === "alpha" || args[0] === "beta")) args = args.slice(1);
  if (patterns.some((p) => follows(p, args, name === "kubectl"))) return ["infra_cli", `${name} deleting a whole resource`];
  if (["terraform", "tofu", "terragrunt"].includes(name) && (args.includes("-destroy") || args.includes("--destroy"))
    && ["apply", "run-all|run apply"].some((p) => follows(p, args, false))) return ["infra_cli", `${name} apply -destroy`];
  if (name === "aws" && args.includes("--recursive") && follows("s3 rm", args, false)) {
    return ["infra_cli", "aws s3 rm --recursive"];
  }
  return null;
}

/** Whether a URL (or bare host) is this machine, or a private address when those are let through. A host we can't
 *  read, such as a variable, isn't. */
function isLocal(dest: string, privateOk: boolean): boolean {
  const authority = dest.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, "").split(/[/?#]/)[0];
  if (authority.includes("\\")) return false;
  const host = authority.slice(authority.lastIndexOf("@") + 1).replace(/:[0-9]*$/, "").toLowerCase();
  return LOCAL_RE.test(host) || (privateOk && PRIVATE_RE.test(host));
}

const deletesByGraphql = (text: string): boolean =>
  MUTATION_RE.test(text) && GRAPHQL_DELETE_RE.test(text.replace(/\\[nrt]/g, " "));

/** An HTTP client's request: an HTTP DELETE, or a GraphQL mutation that deletes, to somewhere else. `whole`: the full
 *  command line holds such a mutation, for a body passed in a variable or on stdin. */
function http(name: string, args: string[], stdin: string, whole: boolean, privateOk: boolean): Hit | null {
  let method = "", dests: string[] = [], rerouted = false, i = 0;
  const data: string[] = [], headers: string[] = [];
  const tool = ["http", "https", "xh", "xhs"].includes(name) ? "http" : name;
  if (PS_HTTP.has(name) || args.some((a) => a.toLowerCase().startsWith("-method"))) {
    while (i < args.length) {
      const a = args[i++], colon = a.startsWith("-") ? a.indexOf(":") : -1;
      const flag = a.startsWith("-") ? (colon < 0 ? a : a.slice(0, colon)).toLowerCase() : "";
      let val = !flag ? a : colon < 0 ? "" : a.slice(colon + 1);
      if (flag && colon < 0 && !PS_SWITCHES.has(flag) && i < args.length && !args[i].startsWith("-")) val = args[i++];
      if (flag.startsWith("-met") || flag.startsWith("-custom")) method = val.toUpperCase();
      else if (flag.startsWith("-b")) data.push(val);
      else if (flag === "-proxy") rerouted = true;
      else if ((flag === "" || flag === "-uri") && val) dests.push(val);
    }
  } else {
    while (i < args.length) {
      const a = args[i++];
      let opt = "", val = "";
      if (a.startsWith("--")) {
        const eq = a.indexOf("=");
        opt = eq < 0 ? a.slice(2) : a.slice(2, eq);
        if (eq >= 0) val = a.slice(eq + 1);
        else if (LONG_VALUED.has(opt) && i < args.length) val = args[i++];
      } else if (a.startsWith("-") && a.length > 1) {
        for (let k = 1; k < a.length; k++) {
          if (!SHORT_VALUED[tool].includes(a[k])) continue;
          opt = SHORT_NAMES[tool][a[k]] ?? "";
          val = a.slice(k + 1);
          if (!val && i < args.length) val = args[i++];
          break;
        }
      } else dests.push(a);
      if (opt === "request" || opt === "method") method = val.toUpperCase();
      else if (opt === "header") headers.push(val);
      else if (opt === "url") dests.push(val);
      else if (DATA.has(opt)) data.push(val);
      else if (REROUTED.has(opt)) rerouted = true;
    }
  }
  if (tool === "http") {
    if (dests.length > 1 && /^[A-Za-z]+$/.test(dests[0])) {
      method = dests[0].toUpperCase();
      dests = dests.slice(1);
    }
    for (const d of dests.slice(1)) data.push(d);
    dests = dests.slice(0, 1).map((d) => (d.startsWith(":") ? "localhost" : d));
  }
  if (tool !== "gh" && dests.length && !rerouted && dests.every((d) => isLocal(d, privateOk))) return null;
  if (method === "DELETE" || headers.some((h) => OVERRIDE_RE.test(h))) return ["http_delete", "an HTTP DELETE to a remote service"];
  const unseen = data.some((d) => d.includes("$") || d.includes("@-"));
  if (deletesByGraphql([...data, stdin].join(" ")) || (unseen && whole)) {
    return ["graphql_delete", "a GraphQL delete mutation sent to a remote API"];
  }
  return null;
}

function files(cmd: string, args: string[]): Hit | null {
  const opts = args.filter((a) => a.startsWith("-")), targets = args.filter((a) => !a.startsWith("-"));
  const short = opts.filter((o) => !o.startsWith("--")).map((o) => o.slice(1)).join("");
  if (cmd === "rm") {
    if (args.includes("--no-preserve-root")) return ["rm", "rm --no-preserve-root"];
    const hit = targets.find((t) => TARGETS.has(t));
    if (hit && (short.toLowerCase().includes("r") || opts.includes("--recursive"))) return ["rm", `rm -r ${hit}`];
  }
  if (cmd === "dd" && args.some((a) => a.startsWith("of=/dev/"))) return ["device", "dd onto a device"];
  if (cmd.startsWith("mkfs")) return ["device", "mkfs"];
  if ((cmd === "chmod" || cmd === "chown") && short.includes("R") && targets.some((t) => TARGETS.has(t))) {
    return ["permissions", `${cmd} -R on a whole tree`];
  }
  if (cmd === "git" && args.includes("push")) {
    const force = short.includes("f") || opts.some((o) => o.startsWith("--force")) || targets.some((t) => t.startsWith("+"));
    if (force && targets.some((t) => PROTECTED_REF_RE.test(t))) return ["force_push", "force-push to main/master"];
  }
  return null;
}

function judge(cmd: Cmd, whole: boolean, privateOk: boolean, depth: number): Hit | null {
  const words = unwrap(cmd.words);
  if (!words.length) return null;
  const pkg = packaged(words);
  if (pkg) return pkg.length ? infra(base(pkg[0]), pkg.slice(1)) : null;
  const name = base(words[0]), args = words.slice(1);
  let stdin = cmd.stdin.join("\n");
  if (cmd.from && TEXT_TOOLS.has(base(cmd.from.words[0]))) {
    stdin += "\n" + cmd.from.words.slice(1).join(" ") + "\n" + cmd.from.stdin.join("\n");
  }
  const inner: [string, boolean][] = []; // command lines this command runs
  if (!TEXT_TOOLS.has(name)) {
    const s = words.findIndex((w, i) => i < words.length - 2 && SHELLS.has(base(w))); // also `docker exec db sh -c …`
    const k = s < 0 ? -1 : words.findIndex((w, j) => j > s && j < words.length - 1 && SHELL_C_RE.test(w));
    if (k > 0) inner.push([words[k + 1], false]);
  }
  if (SHELLS.has(name) && stdin) inner.push([stdin, false]);
  else if (name === "eval") inner.push([args.join(" "), false]);
  else if (name === "pwsh" || name === "powershell") {
    const k = args.findIndex((a) => ["-command", "-c"].includes(a.toLowerCase()));
    if (k >= 0) inner.push([args.slice(k + 1).join(" "), true]);
  } else if (name === "ssh") inner.push([args.slice(pastOptions(args, 0, SSH_VALUED) + 1).join(" "), false]);
  if (depth < MAX_DEPTH) {
    for (const [text, ps] of inner) {
      const hit = find(text, ps, privateOk, depth + 1);
      if (hit) return hit;
    }
  }
  if (SQL_CLIENTS.has(name) && SQL_DESTROY_RE.test(args.join(" ") + "\n" + stdin)) return ["sql", "DROP/TRUNCATE in a database"];
  if (HTTP.has(name) || (name === "gh" && args[0] === "api")) {
    return http(name, name === "gh" ? args.slice(1) : args, stdin, whole, privateOk);
  }
  return files(name, args) ?? infra(name, args);
}

function find(command: string, ps: boolean, privateOk: boolean, depth: number): Hit | null {
  const whole = deletesByGraphql(command);
  for (const cmd of commands(command, ps, depth) ?? rough(command)) {
    const hit = judge(cmd, whole, privateOk, depth);
    if (hit) return hit;
  }
  return null;
}

/** [rule, what] for a command that can delete or overwrite a lot at once, or null. `privateOk` lets HTTP deletes to
 *  private addresses and `.test` hosts through, for agents that can only block. `what` is fixed wording, never tool
 *  input. */
/** The commands in a shell command line, for the checks in known-local.ts. */
export const readCommands = (command: string): { words: string[]; stdin: string[] }[] | null => commands(command, false, 0);

export function findDestructive(command: string, powershell = false, privateOk = false): Hit | null {
  return find(command, powershell, privateOk, 0);
}
