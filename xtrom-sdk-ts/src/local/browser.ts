// Browser automation tools: what a browser action does, by risk — mirror of
// xtrom_sdk/local/browser.py (see its docstring for the model). The differential test runs the same
// scenario file through both runtimes.
export type BrowserKind = "observe" | "input" | "interact" | "submit" | "navigate" | "exec" | "upload" | "credentials";

export interface BrowserOp {
  kind: BrowserKind;
  url?: string;
  typed: string[];
  files: string[];
}

const SERVER_RE = /(^|[_-])(playwright|puppeteer|browser|browsermcp|chrome|chromium|devtools|stagehand|browserbase|hyperbrowser|steel|selenium|webdriver|browser_use)([_-]|$)/i;
const PREFIX_RE = /^(browserbase_stagehand|browserbase|browser|puppeteer|playwright|stagehand|chrome)_/i;

const OP_TABLE: Array<[string, RegExp]> = [
  ["credentials", /(^|_)(cookies?|local_?storage|session_?storage|storage_state|indexed_?db)(_|$)/],
  ["exec", new RegExp(String.raw`^(evaluate(_script)?|run_code(_unsafe)?|javascript(_tool)?|execute(_\w+)?|run_script|eval`
    + String.raw`|(install|reload|uninstall)_extension|trigger_extension_action|(install|launch|uninstall)_pwa`
    + String.raw`|shortcuts_execute|route|unroute|network_state_set|set_extra_http_headers)$`)],
  ["upload", /^(file_upload|upload(_file|_image)?|drop|set_input_files)$/],
  ["navigate", /^(navigate(_page)?|goto|go_to|open_url|open_page|new_page|new_tab|tabs_create(_mcp)?)$/],
  ["dialog", /^handle_dialog$/],
  ["key", /^(press_key|press|key|keyboard_press)$/],
  ["input", /^(type(_text)?|fill(_form|_in)?|form_input|select_option|select|set_value)$/],
  ["interact", /^(click(_at)?|double_click|drag|hover|tap|act)$/],
  ["observe", new RegExp(String.raw`^(snapshot|take_snapshot|screenshot|take_screenshot|\w*console_messages?|\w*network_requests?`
    + String.raw`|tabs|tabs_context(_mcp)?|tabs_close(_mcp)?|list_pages|select_page|close(_page)?|resize(_page|_window)?|wait(_for)?`
    + String.raw`|find|read_page|get_page_text|get_text|extract|observe|navigate_back|navigate_forward|go_back`
    + String.raw`|go_forward|emulate(_media)?|pdf_save|get_config|lighthouse_audit|get_css_styles|performance_\w+`
    + String.raw`|\w*heapsnapshot\w*|screencast_\w+|list_\w+|get_\w+|install|session_create|session_close)$`)],
];

const COMMIT_RE = new RegExp(String.raw`\b(submit|send|pay|payment|buy|purchase|order|checkout|check out|confirm|delete|remove|transfer|post`
  + String.raw`|publish|sign ?in|sign ?up|log ?in|authori[sz]e|allow|approve|accept|grant|save|subscribe|install`
  + String.raw`|merge|deploy|book|reserve|donate|withdraw|share|invite|reply|comment|upload|continue)\b`, "i");
const ENTER_RE = /(^|\+)(enter|return|kp_enter|numpadenter)$/i;

const COMPUTER_OBSERVE = new Set(["screenshot", "zoom", "cursor_position", "mouse_move", "scroll", "wait", "scroll_to", "find"]);
const COMPUTER_INTERACT = new Set(["left_click", "right_click", "middle_click", "double_click", "triple_click",
  "left_click_drag", "left_mouse_down", "left_mouse_up", "hold_key"]);
const TYPED_KEYS = ["text", "value", "values", "promptText", "prompt_text", "function", "code", "script"];
const LABEL_KEYS = ["element", "startElement", "endElement", "description", "action", "instruction", "label", "name", "selector"];

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const words = (name: string) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replaceAll("-", "_").toLowerCase();
const op = (kind: BrowserKind, extra: Partial<BrowserOp> = {}): BrowserOp => ({ kind, typed: [], files: [], ...extra });

export function isBrowserTool(toolName: string): boolean {
  if (toolName === "computer") return true;
  if (!toolName.startsWith("mcp__")) return false;
  const parts = toolName.split("__");
  const [server, tool] = parts.length > 2 ? [parts[1], parts.slice(2).join("__")] : ["", parts[parts.length - 1]];
  return SERVER_RE.test(server) || PREFIX_RE.test(words(tool));
}

function opName(toolName: string): string {
  const tool = toolName.startsWith("mcp__") ? toolName.split("__").pop()! : toolName;
  return words(tool).replace(PREFIX_RE, "");
}

/** String values under `keys`, including inside lists of field objects (fill_form). */
function strings(value: unknown, keys: string[], depth = 0): string[] {
  const out: string[] = [];
  if (depth > 4) return out;
  if (isObj(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (keys.includes(k)) {
        if (typeof v === "string") out.push(v);
        else if (Array.isArray(v)) out.push(...v.filter((x): x is string => typeof x === "string"));
      }
      if (isObj(v) || Array.isArray(v)) out.push(...strings(v, keys, depth + 1));
    }
  } else if (Array.isArray(value)) {
    for (const v of value) out.push(...strings(v, keys, depth + 1));
  }
  return out;
}

function files(input: Obj): string[] {
  const out: string[] = [];
  for (const key of ["paths", "filePaths", "file_paths", "files", "path", "filePath", "file_path"]) {
    const v = input[key];
    if (typeof v === "string") out.push(v);
    else if (Array.isArray(v)) out.push(...v.filter((x): x is string => typeof x === "string"));
  }
  return out;
}

const str = (v: unknown) => (v === undefined || v === null ? "" : String(v));

function computer(input: Obj): BrowserOp {
  const action = str(input.action).toLowerCase();
  const typed = strings(input, ["text"]);
  if (COMPUTER_OBSERVE.has(action)) return op("observe");
  if (COMPUTER_INTERACT.has(action)) return op("interact");
  if (action === "type") return op("input", { typed });
  if (action === "key") return op(ENTER_RE.test(str(input.text).trim()) ? "submit" : "interact");
  // An action we don't know yet could be anything: treat it as a commit (fail closed).
  return op("submit", { typed });
}

/** The browser op for a tool call, or null when it isn't a browser tool or the op is unknown. */
export function classifyBrowser(toolName: string, input: Obj): BrowserOp | null {
  if (!isBrowserTool(toolName)) return null;
  const name = opName(toolName);
  if (name === "computer") return computer(input);
  const typed = strings(input, TYPED_KEYS);
  for (const [kind, rx] of OP_TABLE) {
    if (!rx.test(name)) continue;
    if (kind === "navigate") {
      const url = input.url || input.uri;
      return url ? op("navigate", { url: String(url) }) : op("observe");
    }
    if (kind === "observe" && name === "tabs") {
      return str(input.action).toLowerCase() === "new" && input.url ? op("navigate", { url: String(input.url) }) : op("observe");
    }
    if (kind === "dialog") {
      const accept = input.accept === true || str(input.action).toLowerCase() === "accept";
      return op(accept ? "submit" : "interact", { typed });
    }
    if (kind === "key") return op(ENTER_RE.test(str(input.key || input.text).trim()) ? "submit" : "interact");
    if (kind === "input") {
      const submitKey = str(input.submitKey || input.submit_key);
      return op(input.submit === true || ENTER_RE.test(submitKey) ? "submit" : "input", { typed });
    }
    if (kind === "interact") {
      return op(strings(input, LABEL_KEYS).some((s) => COMMIT_RE.test(s)) ? "submit" : "interact", { typed });
    }
    if (kind === "upload") return op("upload", { typed, files: files(input) });
    return op(kind as BrowserKind, { typed });
  }
  return null;
}
