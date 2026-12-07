"use strict";

const SEVS = ["fix", "review", "plan", "pass"];
const LABEL = { fix: "Must fix", review: "Should review", plan: "Plan for later", pass: "Passed" };
const MODES = {
  local: {
    button: "Run audit",
    hint: "Checks SSH, git, TLS libraries and server settings, listening TLS services, VPNs, certificates, package and firmware signing keys, GPG, age and Kerberos.",
  },
  ssh: {
    button: "Scan servers",
    one: "Scan server",
    placeholder: "git.example.com, user@host:2222",
    label: "SSH server addresses",
    hint: "Reads each server's offered algorithms and host keys. No login is attempted. Separate several servers with spaces, commas or new lines.",
  },
  tls: {
    button: "Scan sites",
    one: "Scan website",
    placeholder: "example.com, smtp://mail.example.com",
    label: "Website or service addresses",
    hint: "Checks TLS versions, post-quantum key exchange, cipher suites and the certificate. For mail and databases use smtp://, imap://, pop3://, ftp://, postgres:// or ldap://. Separate several with spaces, commas or new lines.",
  },
};
const PARALLEL = 4; // remote targets scanned at once
const COLS = 14, ROWS = 8, GAP = 22, R = 5.5;

const $ = (sel, el = document) => el.querySelector(sel);

// h builds an element. Text is always set as text, never parsed as HTML.
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null) el.append(kid);
  return el;
}

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

const chevron = () => {
  const s = svgEl("svg", { viewBox: "0 0 16 16", class: "chev", "aria-hidden": "true" });
  s.append(svgEl("path", { d: "M6 3l5 5-5 5" }));
  return s;
};

// splitTargets reads addresses separated by spaces, commas or new lines.
// "#" starts a comment, so a hosts list can be pasted or loaded as is.
function splitTargets(text) {
  const out = [];
  for (let line of text.split("\n")) {
    line = line.split("#")[0];
    for (const t of line.split(/[\s,]+/)) if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Access: the launch link carries a one-time boot code, traded for a token.
// ---------------------------------------------------------------------------
let token = sessionStorage.getItem("pqc-token") || "";
let hostname = "";

async function boot() {
  const params = new URLSearchParams(location.hash.slice(1));
  if (params.has("token")) token = params.get("token");
  if (params.has("boot")) {
    const res = await fetch("api/boot", { method: "POST", body: JSON.stringify({ code: params.get("boot") }) });
    const body = await res.json().catch(() => ({}));
    if (res.ok) token = body.token;
    else if (!token) showBanner(body.error || "This launch link was already used. Open the private link printed in the terminal.");
  }
  if (location.hash) history.replaceState(null, "", location.pathname);
  if (token) sessionStorage.setItem("pqc-token", token);
  if (!token) {
    showBanner("Open the private link printed in the terminal where PQC Audit is running.");
    return;
  }
  const res = await api("api/info");
  if (!res) return;
  const info = await res.json();
  hostname = info.host.hostname;
  $("#host").replaceChildren(
    h("span", { text: info.host.hostname }),
    h("span", { text: info.host.os }),
    info.host.admin ? h("span", { text: "Administrator" }) : h("span", { class: "warn", text: "Not administrator", title: "Run as root or administrator to also check sshd and every user's keys." }),
  );
  heartbeat();
}

// heartbeat tells PQC Audit a page is still open, so it can quit by itself
// a few minutes after the last tab closes.
function heartbeat() {
  setInterval(async () => {
    try {
      await api("api/ping", { method: "POST" });
    } catch {
      if (!$(".stopped")) showBanner("PQC Audit is no longer running. Start it again to run another audit.");
    }
  }, 30000);
}

function showBanner(text) {
  const b = $("#banner");
  b.textContent = text;
  b.hidden = false;
}

async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { "X-Token": token, "Content-Type": "application/json" } });
  if (res.status === 401) {
    sessionStorage.removeItem("pqc-token");
    const body = await res.json().catch(() => ({}));
    showBanner(body.error || "Access expired. Open the private link printed in the terminal.");
    return null;
  }
  return res;
}

// ---------------------------------------------------------------------------
// Mode switch, the address box and recent addresses
// ---------------------------------------------------------------------------
let kind = "local";

function setMode(k) {
  kind = k;
  const m = MODES[k];
  for (const b of document.querySelectorAll(".modes button")) b.setAttribute("aria-checked", String(b.dataset.kind === k));
  const input = $("#target");
  input.hidden = k === "local";
  $("#target-tools").hidden = k === "local";
  $("#git-remotes-option").hidden = k !== "local";
  input.placeholder = m.placeholder || "";
  $("#target-label").textContent = m.label || "";
  $("#hint").textContent = m.hint;
  $("#form-error").hidden = true;
  updateRunLabel();
  renderRecent();
  if (k !== "local") input.focus();
}

function updateRunLabel() {
  if (controller) return;
  const m = MODES[kind];
  const n = kind === "local" ? 1 : splitTargets($("#target").value).length;
  $("#run").textContent = n <= 1 && m.one ? m.one : m.button;
}

function autosize() {
  const t = $("#target");
  t.style.height = "auto";
  t.style.height = t.scrollHeight + 2 + "px";
}

function renderRecent() {
  const recent = JSON.parse(localStorage.getItem("pqc-recent-" + kind) || "[]");
  const box = $("#recent");
  box.replaceChildren();
  if (!recent.length) return;
  box.append("Recent:", ...recent.map((t) => h("button", {
    type: "button", text: t, title: "Add " + t,
    onclick: () => {
      const cur = splitTargets($("#target").value);
      if (!cur.includes(t)) $("#target").value = [...cur, t].join("\n");
      autosize();
      updateRunLabel();
      $("#target").focus();
    },
  })));
}

function remember(k, targets) {
  const key = "pqc-recent-" + k;
  const list = JSON.parse(localStorage.getItem(key) || "[]").filter((t) => !targets.includes(t));
  localStorage.setItem(key, JSON.stringify([...targets, ...list].slice(0, 6)));
}

// ---------------------------------------------------------------------------
// The lattice: one dot per result. It fills in arrival order while the audit
// runs, then settles into severity order so it reads as a proportion.
// ---------------------------------------------------------------------------
const lattice = {
  dots: [],
  items: [],
  build() {
    const svg = $("#lattice");
    svg.setAttribute("viewBox", `0 0 ${(COLS - 1) * GAP + R * 2} ${(ROWS - 1) * GAP + R * 2}`);
    this.dots = [];
    const frag = document.createDocumentFragment();
    for (let r = 0; r < ROWS; r++) {
      for (let c = 0; c < COLS; c++) {
        const dot = svgEl("circle", { cx: R + c * GAP, cy: R + r * GAP, r: R });
        dot.style.setProperty("--d", `${((c + r) * 0.07).toFixed(2)}s`);
        frag.append(dot);
        this.dots.push(dot);
      }
    }
    svg.replaceChildren(frag);
  },
  reset() {
    this.items = [];
    for (const d of this.dots) {
      d.removeAttribute("class");
      d.style.transitionDelay = "";
    }
  },
  scanning(on) { $("#lattice").classList.toggle("scanning", on); },
  add(sev) {
    const i = this.items.length;
    this.items.push(sev);
    if (i >= this.dots.length) return;
    const d = this.dots[i];
    d.setAttribute("class", sev + " new");
    setTimeout(() => d.classList.remove("new"), 260);
  },
  settle() {
    const n = this.dots.length, total = this.items.length;
    const counts = Object.fromEntries(SEVS.map((s) => [s, this.items.filter((x) => x === s).length]));
    let alloc = counts;
    if (total > n) {
      // Largest-remainder split so the dots stay proportional.
      const raw = SEVS.map((s) => [s, (counts[s] / total) * n]);
      alloc = Object.fromEntries(raw.map(([s, v]) => [s, Math.floor(v)]));
      let left = n - Object.values(alloc).reduce((a, b) => a + b, 0);
      for (const [s] of raw.sort((a, b) => (b[1] % 1) - (a[1] % 1))) if (left-- > 0) alloc[s]++;
    }
    const order = SEVS.flatMap((s) => Array(alloc[s]).fill(s));
    this.dots.forEach((d, i) => {
      d.style.transitionDelay = `${(i % COLS) * 18 + Math.floor(i / COLS) * 30}ms`;
      if (order[i]) d.setAttribute("class", order[i]);
      else d.removeAttribute("class");
    });
  },
};

// ---------------------------------------------------------------------------
// A session is one press of the button: one or more targets, whose results
// are merged into one list. Each target's raw events are kept for export.
// ---------------------------------------------------------------------------
let session = null;
let filter = null; // a severity, or null for all

function renderTally() {
  const counts = session ? session.counts : { fix: 0, review: 0, plan: 0, pass: 0 };
  $("#tally").replaceChildren(...SEVS.map((s) => h("button", {
    type: "button",
    class: `sev-${s}${counts[s] ? "" : " zero"}`,
    "aria-pressed": String(filter === s),
    title: filter === s ? "Show all results" : `Show only ${LABEL[s].toLowerCase()}`,
    onclick: () => { filter = filter === s ? null : s; applyFilter(); renderTally(); },
  }, h("span", { class: "n", text: String(counts[s]) }), h("span", { class: "l", text: LABEL[s] }))));
}

function applyFilter() {
  for (const g of document.querySelectorAll(".group")) {
    g.classList.toggle("filtered-out", filter !== null && g.dataset.sev !== filter);
  }
  if (filter === "pass" && session) showPasses(true);
}

function startSession(targets) {
  session = {
    kind,
    targets,
    multi: targets.length > 1,
    runs: targets.map(() => []), // raw events per target, for export
    groups: new Map(), // sev|title -> {whereList, meta, n}
    places: new Set(), // sev|title|where, for comparing with the last audit
    counts: { fix: 0, review: 0, plan: 0, pass: 0 },
    checks: new Map(), // "i:checkId" or "i" (multi) -> row
    sections: {},
    started: performance.now(),
    done: 0,
    current: "",
  };
  filter = null;
  $("#empty").hidden = true;
  $("#export").hidden = true;
  $("#diff").hidden = true;
  const groups = $("#groups");
  groups.replaceChildren();
  for (const s of SEVS) {
    const count = h("span", { class: "count" });
    const list = s === "pass" ? h("ul", { class: "passes", hidden: true }) : h("ul", { class: "items" });
    const sec = h("section", { class: `group sev-${s}`, "data-sev": s, hidden: true }, h("h2", {}, LABEL[s], count));
    if (s === "pass") {
      const btn = h("button", { type: "button", class: "toggle-passes", "aria-expanded": "false", onclick: () => showPasses(list.hidden) });
      sec.append(btn);
      session.passToggle = btn;
    }
    sec.append(list);
    groups.append(sec);
    session.sections[s] = { sec, list, count };
  }

  $("#checks-panel").hidden = false;
  $("#elapsed").textContent = "";
  $("#checks").replaceChildren();
  if (session.multi) {
    $("#checks-title").textContent = `${targets.length} targets`;
    $("#checks").append(...targets.map((t, i) => {
      const li = h("li", { class: "pending" }, h("span", { class: "st", "aria-hidden": "true" }), h("span", { class: "name", text: t }));
      session.checks.set(String(i), { li, title: t, sevs: { fix: 0, review: 0, plan: 0, pass: 0 } });
      return li;
    }));
  }
  lattice.reset();
  lattice.scanning(true);
  renderTally();
  updateHeadline();
}

// onStart registers one target's checks (single-target sessions list them).
function onStart(i, ev) {
  if (session.multi) {
    const row = session.checks.get(String(i));
    row.li.className = "running";
    row.li.querySelector(".name").textContent = ev.target;
    return;
  }
  $("#checks-title").textContent = ev.target ? `Checking ${ev.target}` : "Checks";
  $("#checks").replaceChildren(...ev.checks.map((c) => {
    const li = h("li", { class: "pending" }, h("span", { class: "st", "aria-hidden": "true" }), h("span", { class: "name", text: c.title }));
    session.checks.set(`${i}:${c.id}`, { li, title: c.title, sevs: { fix: 0, review: 0, plan: 0, pass: 0 } });
    return li;
  }));
}

function rowFor(i, checkId) {
  return session.checks.get(session.multi ? String(i) : `${i}:${checkId}`);
}

function showPasses(open) {
  const { list } = session.sections.pass;
  list.hidden = !open;
  updatePassToggle();
}

function updatePassToggle() {
  const { list } = session.sections.pass;
  const n = session.counts.pass;
  session.passToggle.textContent = list.hidden ? `Show ${n} passed ${n === 1 ? "check" : "checks"}` : "Hide passed checks";
  session.passToggle.setAttribute("aria-expanded", String(!list.hidden));
}

function bump(sev, i, checkId) {
  const row = rowFor(i, checkId);
  if (row) row.sevs[sev]++;
  lattice.add(sev);
}

function addFinding(i, ev) {
  const key = ev.sev + "|" + ev.title;
  let g = session.groups.get(key);
  const sec = session.sections[ev.sev];
  if (!g) {
    const id = "f" + session.groups.size;
    const whereList = h("ul", { class: "where" });
    const meta = h("span", { class: "f-meta" });
    const body = h("div", { class: "f-body", id, hidden: true },
      h("div", {}, h("h3", { text: "Where" }), whereList),
      h("div", { class: "fix" }, h("h3", { text: "How to fix" }), renderFix(ev.fix)));
    const head = h("button", {
      type: "button", class: "f-head", "aria-expanded": "false", "aria-controls": id,
      onclick: () => {
        const open = head.getAttribute("aria-expanded") !== "true";
        head.setAttribute("aria-expanded", String(open));
        body.hidden = !open;
      },
    }, h("span", { class: "f-title", text: ev.title }), meta, chevron());
    const li = h("li", { class: `finding sev-${ev.sev} arrive` }, head, body);
    li.addEventListener("animationend", () => li.classList.remove("arrive"), { once: true });
    sec.list.append(li);
    sec.sec.hidden = false;
    g = { whereList, meta, n: 0 };
    session.groups.set(key, g);
    session.counts[ev.sev]++;
    sec.count.textContent = String(sec.list.children.length);
    renderTally();
  }
  g.n++;
  const place = key + "|" + stable(ev.where);
  session.places.add(place);
  g.whereList.append(h("li", { text: ev.where, "data-place": place }));
  g.meta.textContent = g.n === 1 ? "1 place" : `${g.n} places`;
  bump(ev.sev, i, ev.check);
}

// stable drops parts of a place that change on every run (timestamps in
// error messages), so the comparison with the last audit isn't fooled.
function stable(where) {
  return where.replace(/\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)?/g, "");
}

// renderFix shows prose as paragraphs and indented lines as copyable code.
function renderFix(text) {
  const out = [];
  let code = [];
  const flush = () => {
    if (!code.length) return;
    const src = code.join("\n");
    const btn = h("button", { type: "button", class: "copy", text: "Copy" });
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(src);
        btn.textContent = "Copied";
      } catch {
        btn.textContent = "Select and copy";
      }
      setTimeout(() => (btn.textContent = "Copy"), 1600);
    });
    out.push(h("div", { class: "code" }, h("pre", {}, h("code", { text: src })), btn));
    code = [];
  };
  for (const line of (text || "").split("\n")) {
    if (line.startsWith("    ")) code.push(line.slice(4));
    else { flush(); if (line.trim()) out.push(h("p", { text: line })); }
  }
  flush();
  return out;
}

function addPass(i, ev) {
  const sec = session.sections.pass;
  sec.list.append(h("li", { text: ev.text }));
  sec.sec.hidden = false;
  session.counts.pass++;
  sec.count.textContent = String(session.counts.pass);
  updatePassToggle();
  renderTally();
  bump("pass", i, ev.check);
}

function addNote(i, ev) {
  if (session.multi) return; // per-check notes don't fit the per-target list
  const row = rowFor(i, ev.check);
  if (row) row.li.append(h("span", { class: "note", text: ev.text }));
}

function markDone(row) {
  const worst = SEVS.find((s) => s !== "pass" && row.sevs[s]);
  row.li.className = "done" + (worst ? " has-" + worst : "");
  const parts = SEVS.filter((s) => row.sevs[s]).map((s) => `${row.sevs[s]} ${LABEL[s].toLowerCase()}`);
  if (parts.length || !row.li.querySelector(".note")) {
    row.li.querySelector(".name").after(h("span", { class: "counts", text: parts.length ? parts.join(", ") : "Nothing to report" }));
  }
}

function checkState(i, ev) {
  if (session.multi) return;
  const row = rowFor(i, ev.check);
  if (!row) return;
  if (ev.state === "running") {
    row.li.className = "running";
    session.current = row.title;
    updateHeadline();
  } else {
    markDone(row);
  }
}

function targetDone(i) {
  session.done++;
  if (session.multi) {
    const row = session.checks.get(String(i));
    if (row) markDone(row);
  }
  updateHeadline();
}

function sessionName() {
  if (session.multi) return `${session.targets.length} targets`;
  return session.kind === "local" ? hostname || "this computer" : session.targets[0];
}

function updateHeadline(summary, stopped) {
  const name = sessionName();
  const hl = $("#headline");
  const lede = $("#lede");
  if (!summary) {
    if (session.multi) hl.textContent = `Scanning ${Math.min(session.done + 1, session.targets.length)} of ${session.targets.length} targets…`;
    else hl.textContent = session.current ? `Checking ${session.current.toLowerCase()}…` : `Auditing ${name}…`;
    lede.textContent = "Results appear below as each check finishes.";
    return;
  }
  const { fix, review, plan } = summary;
  if (stopped) hl.textContent = `Stopped. Partial results for ${name}.`;
  else if (fix) hl.textContent = `${fix} ${fix === 1 ? "thing" : "things"} to fix on ${name}.`;
  else if (review) hl.textContent = `Nothing urgent on ${name}. ${review} to review.`;
  else hl.textContent = `${name} ${session.multi ? "meet" : "meets"} the guidance today.`;
  const bits = [];
  if (fix) bits.push("Start with the must-fix items: each one shows where it was found and the exact change to make.");
  if (plan) bits.push(`${plan} ${plan === 1 ? "item is" : "items are"} fine today but quantum-vulnerable, so keep ${plan === 1 ? "it" : "them"} on your migration list.`);
  if (!bits.length) bits.push("Run it again after changes, or scan another server.");
  lede.textContent = bits.join(" ");
}

// ---------------------------------------------------------------------------
// Comparing with the last audit of the same targets
// ---------------------------------------------------------------------------
function sessionKey() {
  const targets = session.kind === "local" ? [hostname] : [...session.targets].sort();
  return "pqc-last-" + session.kind + ":" + targets.join(",");
}

function compareWithLast() {
  const key = sessionKey();
  const prev = JSON.parse(localStorage.getItem(key) || "null");
  localStorage.setItem(key, JSON.stringify({ at: Date.now(), places: [...session.places] }));
  if (!prev) return;
  const before = new Set(prev.places);
  const fresh = [...session.places].filter((p) => !before.has(p));
  const gone = prev.places.filter((p) => !session.places.has(p));
  for (const p of fresh) {
    for (const li of document.querySelectorAll(".where li")) if (li.dataset.place === p) li.classList.add("new-place");
  }
  const when = new Date(prev.at).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  const diff = $("#diff");
  if (!fresh.length && !gone.length) {
    diff.replaceChildren(`No changes since the last audit (${when}).`);
  } else {
    diff.replaceChildren(`Since the last audit (${when}): `,
      h("span", { class: "new", text: `${fresh.length} new` }), ", ",
      h("span", { class: "fixed", text: `${gone.length} fixed` }), ".");
  }
  diff.hidden = false;
  if (gone.length) {
    const list = h("ul", { class: "gone" }, gone.map((p) => {
      const [, title, where] = p.split("|");
      return h("li", {}, h("strong", { text: title }), " ", where);
    }));
    $("#groups").append(h("section", { class: "group sev-gone", "data-sev": "gone" },
      h("h2", {}, "Fixed since the last audit", h("span", { class: "count", text: String(gone.length) })), list));
  }
}

function finish(stopped) {
  lattice.scanning(false);
  lattice.settle();
  for (const row of session.checks.values()) if (row.li.classList.contains("running")) row.li.className = "pending";
  const secs = ((performance.now() - session.started) / 1000).toFixed(1);
  $("#elapsed").textContent = stopped ? `Stopped after ${secs}s` : `Finished in ${secs}s`;
  updateHeadline(session.counts, stopped);
  if (!stopped) compareWithLast();
  $("#export").hidden = session.runs.every((r) => r.length === 0);
  // Open the first must-fix finding so the next step is visible.
  const firstFix = session.sections.fix.list.querySelector(".f-head");
  if (firstFix && !stopped) firstFix.click();
  setRunning(false);
}

// ---------------------------------------------------------------------------
// Export: the page sends back the events it received; the server renders them.
// ---------------------------------------------------------------------------
async function exportReport(format, btn) {
  btn.disabled = true;
  try {
    const res = await api("api/report?format=" + format, { method: "POST", body: JSON.stringify({ runs: session.runs.filter((r) => r.length) }) });
    if (!res) return;
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      showBanner(body.error || "The report could not be made.");
      return;
    }
    const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "")?.[1] || "pqc-audit-report";
    const url = URL.createObjectURL(await res.blob());
    const a = h("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } finally {
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// Running audits: each response is newline-delimited JSON, read as it arrives.
// ---------------------------------------------------------------------------
let controller = null;
let scanning = Promise.resolve(); // the current scan(), so Quit can wait for it to unwind

function setRunning(on) {
  const btn = $("#run");
  btn.classList.toggle("stop", on);
  if (on) btn.textContent = "Stop";
  for (const b of document.querySelectorAll(".modes button")) b.disabled = on;
  $("#target").disabled = on;
  $("#git-remotes").disabled = on;
  if (!on) updateRunLabel();
}

// runOne streams one target's audit into the session. It returns true if
// the audit finished, false if it was stopped.
async function runOne(i, target) {
  const body = { kind: session.kind, target, options: { gitRemotes: session.kind === "local" && $("#git-remotes").checked } };
  const res = await api("api/scan", { method: "POST", body: JSON.stringify(body), signal: controller.signal });
  if (!res) throw new Error("access");
  if (!res.ok) {
    const b = await res.json().catch(() => ({}));
    throw new Error(b.error || "The audit could not start.");
  }
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  let finished = false;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const ev = JSON.parse(line);
      session.runs[i].push(ev);
      switch (ev.type) {
        case "start": onStart(i, ev); break;
        case "check": checkState(i, ev); break;
        case "finding": addFinding(i, ev); break;
        case "pass": addPass(i, ev); break;
        case "note": addNote(i, ev); break;
        case "done": finished = true; break;
        // "asset" events are kept for export but not shown.
      }
    }
  }
  targetDone(i);
  return finished;
}

async function scan() {
  if (controller) { controller.abort(); return; }
  const err = $("#form-error");
  err.hidden = true;
  const targets = kind === "local" ? [""] : splitTargets($("#target").value);
  if (!targets.length) {
    err.textContent = kind === "ssh" ? "Enter an SSH server address, such as git.example.com." : "Enter a website address, such as example.com.";
    err.hidden = false;
    $("#target").focus();
    return;
  }
  if (targets.length > 200) {
    err.textContent = `That's ${targets.length} addresses. Scan up to 200 at a time, or use pqc-audit scan in a terminal for more.`;
    err.hidden = false;
    return;
  }
  controller = new AbortController();
  setRunning(true);
  startSession(targets);
  let stopped = false;
  const errors = [];
  let next = 0;
  const worker = async () => {
    while (next < targets.length && !controller.signal.aborted) {
      const i = next++;
      try {
        await runOne(i, targets[i]);
      } catch (e) {
        if (e.name === "AbortError") { stopped = true; return; }
        if (e.message === "access") { stopped = true; controller.abort(); return; }
        errors.push(`${targets[i] || "This computer"}: ${e.message}`);
        targetDone(i);
      }
    }
  };
  try {
    await Promise.all(Array.from({ length: Math.min(PARALLEL, targets.length) }, worker));
  } finally {
    stopped = stopped || controller.signal.aborted;
    controller = null;
  }
  if (errors.length) {
    err.textContent = errors.length === targets.length && errors.length === 1 ? errors[0].replace(/^[^:]+: /, "") : errors.join(" · ");
    err.hidden = false;
  }
  if (kind !== "local") remember(kind, targets.filter((_, i) => session.runs[i].length));
  renderRecent();
  finish(stopped);
}

// ---------------------------------------------------------------------------
// Quit stops the program itself, then the page says so.
// ---------------------------------------------------------------------------
async function quit() {
  if (controller && !confirm("An audit is still running. Stop it and quit PQC Audit?")) return;
  if (controller) { controller.abort(); await scanning; }
  const res = await api("api/quit", { method: "POST" }).catch(() => null);
  if (!res || !res.ok) {
    showBanner("PQC Audit did not respond. It may already have stopped; otherwise press Ctrl+C in its terminal.");
    return;
  }
  sessionStorage.removeItem("pqc-token");
  document.title = "PQC Audit (stopped)";
  $("#quit").remove();
  $("#host").replaceChildren();
  $("#banner").hidden = true;
  $("main").replaceChildren(h("section", { class: "stopped" },
    h("h1", { text: "PQC Audit has stopped." }),
    h("p", { text: "You can close this tab. Run pqc-audit again to start a new audit." })));
}

// ---------------------------------------------------------------------------
document.addEventListener("DOMContentLoaded", () => {
  $("#quit").addEventListener("click", quit);
  lattice.build();
  renderTally();
  setMode("local");
  for (const b of document.querySelectorAll(".modes button")) b.addEventListener("click", () => setMode(b.dataset.kind));
  // Arrow keys move between modes, as in a radio group.
  $(".modes").addEventListener("keydown", (e) => {
    const keys = Object.keys(MODES);
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const next = keys[(keys.indexOf(kind) + step + keys.length) % keys.length];
    setMode(next);
    $(`.modes [data-kind="${next}"]`).focus();
  });
  const target = $("#target");
  target.addEventListener("input", () => { autosize(); updateRunLabel(); });
  // Enter runs the scan; Shift+Enter adds a line for another address.
  target.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#scan-form").requestSubmit(); }
  });
  $("#target-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const loaded = splitTargets(await file.text());
    target.value = [...new Set([...splitTargets(target.value), ...loaded])].join("\n");
    e.target.value = "";
    autosize();
    updateRunLabel();
  });
  for (const b of document.querySelectorAll(".export button")) b.addEventListener("click", () => exportReport(b.dataset.format, b));
  $("#scan-form").addEventListener("submit", (e) => { e.preventDefault(); if (controller) scan(); else scanning = scan(); });
  boot();
});
