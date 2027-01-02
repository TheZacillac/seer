// Shared by every Seer view: the server pastes this file in place of the
// script marker when it loads a view
// (see `_UI_SHARED` in server.py), so each page it serves is still one
// self-contained file.
//
// The host renders a view in a sandboxed iframe and talks to it over
// postMessage (JSON-RPC 2.0, the io.modelcontextprotocol/ui protocol). A view
// reads the tool's text result: the untrusted-data marker line, then JSON.
// Every string in a result came from a registry, a DNS answer or a web
// server: it reaches the page through textContent only, after control and
// bidi characters are stripped.

// The first line of every Seer tool result (UNTRUSTED_PREAMBLE in server.py).
const PREAMBLE = "[TOOL RESULT";

// --- Safe text ---------------------------------------------------------------

// C0/C1 controls (keeping tab and newline) and the formatting characters
// that can reorder or hide text: the Arabic letter mark, zero-width space,
// joiners and LRM/RLM, the bidi embeddings and overrides, word joiner and
// invisible operators, the bidi isolates, and the BOM. Written as escapes:
// raw, they would reorder this source in an editor.
const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;

/** One line of remote text: no controls, no line breaks. */
function line(value) {
  return String(value ?? "").replace(UNSAFE, "").replace(/\s+/g, " ").trim();
}

/** A block of remote text (evidence, a raw record): line breaks kept. */
function block(value) {
  return String(value ?? "").replace(/\r\n?/g, "\n").replace(UNSAFE, "").trim();
}

/** Build an element. Strings become text nodes, never markup. */
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "style") {
      for (const [prop, v] of Object.entries(value)) {
        if (prop.startsWith("--")) node.style.setProperty(prop, v);
        else node.style[prop] = v;
      }
    }
    else if (key === "on") for (const [type, fn] of Object.entries(value)) node.addEventListener(type, fn);
    else if (key.startsWith("aria-") || key.startsWith("data-") || key === "role" || key === "tabindex") node.setAttribute(key, String(value));
    else node[key] = value;
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

// --- Small formatting helpers ------------------------------------------------

function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

function capitalize(word) {
  return word.charAt(0).toUpperCase() + word.slice(1);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** A list of remote strings, cleaned, empties dropped. */
function lines(values) {
  return Array.isArray(values) ? values.map(line).filter(Boolean) : [];
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** A timestamp or date string as "9 Oct 2007" (UTC), or "" if unreadable. */
function day(value) {
  const t = Date.parse(String(value ?? ""));
  if (Number.isNaN(t)) return "";
  const d = new Date(t);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

/** Whole days from now until `value` (negative once past), or null. */
function daysUntil(value) {
  const t = Date.parse(String(value ?? ""));
  return Number.isNaN(t) ? null : Math.floor((t - Date.now()) / 86400000);
}

/** "in 214 days" / "today" / "3 days ago". */
function relativeDays(days) {
  if (days === 0) return "today";
  if (days > 0) return `in ${plural(days, "day", "days")}`;
  return `${plural(-days, "day", "days")} ago`;
}

// seer-core's `contract::EXPIRING_SOON_DAYS`, pasted in by the server.
const EXPIRING_SOON_DAYS = /* seer:expiring_soon_days */;

/** Tone for something that runs out in `days` (certificates, registrations). */
function expiryTone(days) {
  if (typeof days !== "number") return "muted";
  if (days < 0) return "danger";
  if (days < EXPIRING_SOON_DAYS) return "warning";
  return "success";
}

/** Tone for an HTTP status code; not a number (no answer) is danger. */
function httpTone(code) {
  if (typeof code !== "number") return "danger";
  if (code < 300) return "success";
  if (code < 400) return "info";
  if (code < 500) return "warning";
  return "danger";
}

/** A labelled value row for a definition list. Skipped when empty. */
function fact(label, ...value) {
  const shown = value.flat().filter((v) => v !== null && v !== undefined && v !== "");
  if (!shown.length) return null;
  return el("div", { class: "fact" }, el("dt", {}, label), el("dd", {}, shown));
}

function chip(text, tone, title) {
  return el("span", { class: `pill ${tone || "muted"}`, title }, text);
}

/** A ring that empties as `days` run out of `total`, the count in its middle. */
function ring(days, total, tone) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = (tag, attrs) => {
    const node = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    return node;
  };
  const r = 30;
  const length = 2 * Math.PI * r;
  const share = typeof days === "number" && total > 0 ? Math.max(0, Math.min(1, days / total)) : 0;
  const root = svg("svg", { viewBox: "0 0 76 76", width: 76, height: 76, class: `ring ${tone}`, "aria-hidden": "true" });
  root.append(svg("circle", { cx: 38, cy: 38, r, fill: "none", "stroke-width": 7, class: "ring-track" }));
  // An empty arc would still draw its round cap as a dot.
  if (share > 0) root.append(svg("circle", {
      cx: 38, cy: 38, r, fill: "none", "stroke-width": 7, "stroke-linecap": "round", class: "ring-fill",
      "stroke-dasharray": `${share * length} ${length}`, transform: "rotate(-90 38 38)",
    }));
  const label = svg("text", { x: 38, y: 42, "text-anchor": "middle", class: "ring-text" });
  label.textContent = typeof days === "number" ? String(days) : "–";
  root.append(label);
  return root;
}

// --- Registration records (the registration card and the bulk table) -------

/** The vCard `fn` (or another property) of an RDAP entity. */
function vcard(entity, prop) {
  const card = entity && Array.isArray(entity.vcardArray) ? entity.vcardArray[1] : null;
  if (!Array.isArray(card)) return "";
  const hit = card.find((p) => Array.isArray(p) && p[0] === prop);
  return hit ? line(String(hit[3] ?? "").replace(/^tel:/, "")) : "";
}

function withRole(entities, role) {
  return (Array.isArray(entities) ? entities : []).find((e) => Array.isArray(e?.roles) && e.roles.includes(role));
}

function fromRdap(d) {
  const event = (action) => (Array.isArray(d.events) ? d.events : []).find((e) => e?.eventAction === action)?.eventDate;
  const registrar = withRole(d.entities, "registrar");
  const abuse = withRole(registrar?.entities, "abuse");
  const signed = d.secureDNS?.delegationSigned;
  return {
    domain: line(d.ldhName || d.unicodeName).toLowerCase(),
    registrar: vcard(registrar, "fn"),
    created: event("registration"),
    expires: event("expiration"),
    updated: event("last changed"),
    status: lines(d.status),
    nameservers: (Array.isArray(d.nameservers) ? d.nameservers : []).map((n) => line(n?.ldhName || n?.unicodeName).toLowerCase()).filter(Boolean),
    dnssec: signed === true ? "signed" : signed === false ? "unsigned" : "",
    abuseEmail: vcard(abuse, "email"),
    abusePhone: vcard(abuse, "tel"),
  };
}

function fromWhois(d) {
  return {
    domain: line(d.domain),
    registrar: line(d.registrar),
    created: d.creation_date,
    expires: d.expiration_date,
    updated: d.updated_date,
    status: lines(d.status),
    nameservers: lines(d.nameservers).map((n) => n.toLowerCase()),
    dnssec: line(d.dnssec),
    block: d.block,
  };
}

function fromInfo(d) {
  if (d.source === "available") {
    const verdict = line(d.availability_verdict);
    return {
      domain: line(d.domain),
      unregistered: { available: /^(likely_)?available$/.test(verdict), block: verdict === "blocked" ? {} : null },
    };
  }
  const notes = {};
  for (const s of Array.isArray(d.status_descriptions) ? d.status_descriptions : []) notes[line(s?.code)] = line(s?.description);
  return {
    ...fromWhois(d),
    abuseEmail: line(d.registrar_abuse_email),
    abusePhone: line(d.registrar_abuse_phone),
    statusNotes: notes,
    source: d.source === "both" ? "RDAP and WHOIS" : line(d.source).toUpperCase(),
  };
}

/** seer_lookup, seer_info, seer_whois or seer_rdap_domain JSON as one
 *  record, or null. */
function registration(p) {
  if (!isObject(p)) return null;
  if (p.source === "rdap" && isObject(p.data)) {
    const record = { ...fromRdap(p.data), source: "RDAP" };
    // As seer-core's LookupResult accessors: WHOIS fills what RDAP left out.
    const whois = isObject(p.whois_fallback) ? fromWhois(p.whois_fallback) : {};
    for (const key of ["registrar", "created", "expires"]) record[key] ||= whois[key];
    return record;
  }
  if (p.source === "whois" && isObject(p.data)) return { ...fromWhois(p.data), source: "WHOIS" };
  if (p.source === "available" && isObject(p.data)) return { domain: line(p.data.domain), unregistered: p.data };
  if (p.objectClassName === "domain") return { ...fromRdap(p), source: "RDAP" };
  if ("rdap_url" in p) return fromInfo(p);
  if (typeof p.domain === "string" && "whois_server" in p) return { ...fromWhois(p), source: "WHOIS" };
  return null;
}

/** The pill for a name no registry has a record of (`registration().unregistered`). */
function unregisteredChip(a) {
  if (isObject(a.block)) return chip("Blocked", "warning");
  return a.available ? chip("Not registered", "success") : chip("Unknown", "muted");
}

/** A nested record field as one line: SVCB/HTTPS `params` (`[{key, value}]`)
 * as `key=value` (a bare `key` when the value is empty), anything else as
 * its JSON. Both go through `line()`, like every other remote string. */
function nestedText(v) {
  if (Array.isArray(v) && v.every((p) => isObject(p) && "key" in p)) {
    return v.map((p) => (line(p.value) ? `${line(p.key)}=${line(p.value)}` : line(p.key))).join(" ");
  }
  return line(JSON.stringify(v));
}

/** One DNS record's data (`{record_type, value: {...}}`) as text. */
function recordText(record) {
  const value = record?.data?.value;
  // TXT is {text, strings}: the same data twice.
  if (typeof value?.text === "string") return line(value.text);
  if (isObject(value)) return Object.values(value).map((v) => (isObject(v) || Array.isArray(v) ? nestedText(v) : line(v))).join(" ");
  return line(value);
}

// --- Host connection (JSON-RPC over postMessage) -----------------------------

let nextId = 1;
const pending = new Map();

function post(message) {
  window.parent.postMessage({ jsonrpc: "2.0", ...message }, "*");
}

// How long the host gets to answer ui/initialize before the view gives up.
const INITIALIZE_TIMEOUT_MS = 10000;

/** Send a request; `timeoutMs` (optional) rejects it if the host never answers. */
function request(method, params, timeoutMs) {
  const id = nextId++;
  post({ id, method, params });
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    if (timeoutMs) {
      setTimeout(() => {
        if (!pending.delete(id)) return;
        reject(new Error("the host did not answer."));
      }, timeoutMs);
    }
  });
}

function notify(method, params) {
  post({ method, params });
}

// The view's handlers for host notifications, set by `connect`.
const handlers = { input: null, result: null, cancelled: null };

window.addEventListener("message", (event) => {
  // Only the host may talk to the view.
  if (event.source !== window.parent) return;
  const msg = event.data;
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") return;

  if (msg.method === undefined && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) reject(new Error(line(msg.error.message) || "The host refused the request."));
    else resolve(msg.result);
    return;
  }
  if (typeof msg.method !== "string") return;
  if (msg.id !== undefined) {
    // Requests from the host.
    if (msg.method === "ping" || msg.method === "ui/resource-teardown") {
      post({ id: msg.id, result: {} });
    } else {
      post({ id: msg.id, error: { code: -32601, message: "Method not found" } });
    }
    return;
  }
  const params = msg.params || {};
  switch (msg.method) {
    case "ui/notifications/tool-input":
      if (handlers.input) handlers.input(isObject(params.arguments) ? params.arguments : null);
      break;
    case "ui/notifications/tool-result":
      if (handlers.result) handlers.result(params);
      break;
    case "ui/notifications/tool-cancelled":
      if (handlers.cancelled) handlers.cancelled();
      break;
    case "ui/notifications/host-context-changed":
      applyHostContext(params);
      break;
  }
});

function applyHostContext(context) {
  if (!context || typeof context !== "object") return;
  const root = document.documentElement;
  if (context.theme === "light" || context.theme === "dark") root.style.colorScheme = context.theme;
  const vars = context.styles && context.styles.variables;
  if (vars && typeof vars === "object") {
    for (const [name, value] of Object.entries(vars)) {
      if (name.startsWith("--") && typeof value === "string") root.style.setProperty(name, value);
    }
  }
}

// Report the content height so the host can size the frame.
function watchSize() {
  let scheduled = false;
  let last = "";
  const send = () => {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      scheduled = false;
      const html = document.documentElement;
      const before = html.style.height;
      html.style.height = "max-content";
      const height = Math.ceil(html.getBoundingClientRect().height);
      html.style.height = before;
      const width = Math.ceil(window.innerWidth);
      if (`${width}x${height}` !== last) {
        last = `${width}x${height}`;
        notify("ui/notifications/size-changed", { width, height });
      }
    });
  };
  send();
  const observer = new ResizeObserver(send);
  observer.observe(document.documentElement);
  observer.observe(document.body);
}

/** Start the view: `on` holds `input(args)`, `result(callToolResult)`,
 *  `cancelled()` and `failed(message)` (the host never started the view). */
async function connect(name, on) {
  Object.assign(handlers, on);
  try {
    const result = await request("ui/initialize", {
      appInfo: { name, version: "1" },
      appCapabilities: {},
      protocolVersion: "2026-01-26",
    }, INITIALIZE_TIMEOUT_MS);
    applyHostContext(result && result.hostContext);
    notify("ui/notifications/initialized", {});
  } catch (err) {
    on.failed("The host did not start this view: " + err.message);
  }
  watchSize();
}

// --- Reading results ---------------------------------------------------------

/** A CallToolResult as {payload} (its JSON, after the untrusted-data marker)
 *  or {problem}: the tool's error, or text that is not JSON. */
function readResult(result, failed) {
  const content = Array.isArray(result && result.content) ? result.content : [];
  const first = content.find((c) => c && c.type === "text" && typeof c.text === "string");
  let text = first ? first.text : "";
  if (text.startsWith(PREAMBLE)) text = text.slice(text.indexOf("\n") + 1);
  if (result && result.isError) return { problem: line(text) || failed };
  try {
    return { payload: JSON.parse(text) };
  } catch (_) {
    return { problem: "This result is not JSON, so there is nothing to draw here." };
  }
}

/** A read-only card: waits for the result, then draws `draw(payload, args)`.
 *  `accepts(payload)` says whether the JSON is this view's shape; `waiting(args)`
 *  is the line shown until the result arrives. */
function card({ name, accepts, draw, waiting, failed }) {
  const state = { args: null, payload: null, problem: null };
  const render = () => {
    const app = document.getElementById("app");
    let view;
    if (state.payload !== null) view = draw(state.payload, state.args);
    else if (state.problem) view = el("p", { class: "notice", role: "alert" }, state.problem);
    else view = el("p", { class: "waiting" }, el("span", { class: "spin" }, waiting(state.args)));
    app.replaceChildren(...[view].flat(Infinity).filter(Boolean));
  };
  const show = (outcome) => {
    if (outcome.problem) state.problem = outcome.problem;
    else if (accepts(outcome.payload)) state.payload = outcome.payload;
    else state.problem = "This result is not in the shape this view draws.";
    render();
  };
  connect(name, {
    input(args) { state.args = args; render(); },
    result(result) { show(readResult(result, failed)); },
    cancelled() { if (state.payload === null) show({ problem: "The call was cancelled before it finished." }); },
    failed(message) { show({ problem: message }); },
  });
  render();
}

/** The `domain` (or another string argument) of the call, cleaned, or "". */
function argument(args, key) {
  return args && typeof args[key] === "string" ? line(args[key]) : "";
}
