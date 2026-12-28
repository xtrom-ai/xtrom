// Inline Python (`python3 -c …`, `python3 - <<'EOF'`) that only computes, and reads or edits files: what the agent's
// own file tools do without asking. A list of what is allowed: anything else is asked about. Mirrors
// xtrom_sdk/local/inline_python.py rule for rule; shared cases in xtrom-engine/known_local_cases.json.

const MODULES = "json|re|collections|math|datetime|itertools|statistics|csv|textwrap|random|string|decimal|fractions|html"
  + "|unicodedata|pathlib|difflib|hashlib|base64|time|io|glob";
const NAME = "[A-Za-z][A-Za-z0-9_]*";
const IMPORT_RE = new RegExp(
  String.raw`(^|\n)[ \t]*(?:import[ \t]+(?:${MODULES}|sys)(?:[ \t]+as[ \t]+${NAME})?`
  + String.raw`(?:[ \t]*,[ \t]*(?:${MODULES}|sys)(?:[ \t]+as[ \t]+${NAME})?)*`
  + String.raw`|from[ \t]+(?:${MODULES}|collections\.abc)[ \t]+import[ \t]+(${NAME}(?:[ \t]+as[ \t]+${NAME})?`
  + String.raw`(?:[ \t]*,[ \t]*${NAME}(?:[ \t]+as[ \t]+${NAME})?)*))[ \t]*(?=[;#\n]|$)`, "g");
const SYS_OK_RE = /\bsys\.(?:argv|stdin|stdout|stderr|exit|version|version_info|maxsize)\b/g;
const REACHES_RE = new RegExp([
  // Python's internals, private names, frames and code objects.
  String.raw`__|\.[ \t\n\f\v]*_|\.[ \t\n\f\v]*(?:f|tb|gi|cr|ag|co)_|\bmro\b|\bFormatter\b|coding[ \t]*[:=]`,
  // Modules that reach the system, however they are got at (`pathlib.os`, `from glob import os`).
  String.raw`\b(?:os|sys|import|posix|nt|posixpath|ntpath|subprocess|shutil|socket|ctypes|importlib|builtins|types|inspect`
  + String.raw`|pickle|marshal|operator|codecs|runpy|pkgutil|zipimport|multiprocessing|asyncio|pty|webbrowser|tempfile`
  + String.raw`|gc|copyreg|linecache|bltns)\b`,
  // Code made at run time, or reflection.
  String.raw`\b(?:exec|eval|getattr|setattr|delattr|globals|locals|vars|breakpoint|help)\b|(?<!\bre\.)\bcompile\b`,
  String.raw`\b(?:Function|Method|Code|Module)Type\b`,
  String.raw`\b(?:unlink|rmdir|rmtree|chmod|lchmod|symlink_to|hardlink_to|link_to)\b`,
].join("|"));
/** What a shell would replace before Python sees it. */
const SHELL_RE = /`|\$[A-Za-z0-9_{(@*#?!$-]/;

/** Whether the script only computes and works on files. `verbatim`: the shell passes it on unchanged. */
export function onlyEditsFiles(source: string, verbatim: boolean): boolean {
  if (!verbatim && SHELL_RE.test(source)) return false;
  // Python reads look-alike letters as the plain ones, and joins a line ending in a backslash to the next.
  const code = source.replace(/\\\r?\n/g, "").normalize("NFKC").replaceAll("\r", "\n");
  if (/\bsys[ \t]+as\b/.test(code)) return false;
  const rest = code.replace(IMPORT_RE, (_m, start: string, names?: string) => start + (names ?? ""))
    .replace(SYS_OK_RE, "name").replace(/\b__name__\b/g, "name");
  return !REACHES_RE.test(rest);
}
