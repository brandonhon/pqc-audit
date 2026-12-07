"use strict";

const SEVS = ["fix", "review", "plan", "pass"];
const LABEL = { fix: "Must fix", review: "Should review", plan: "Plan for later", pass: "Passed" };
const MODES = {
  local: {
    button: "Run audit",
    hint: "Checks SSH, git, TLS libraries and server settings, listening TLS services, VPNs, certificates, package and firmware signing keys, GPG and Kerberos.",
  },
  ssh: {
    button: "Scan server",
    placeholder: "host, user@host or host:2222",
    label: "SSH server address",
    hint: "Reads the server's offered algorithms and host keys. No login is attempted.",
  },
  tls: {
    button: "Scan website",
    placeholder: "example.com or host:8443",
    label: "Website address",
    hint: "Checks TLS versions, post-quantum key exchange, cipher suites and the certificate.",
  },
};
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

// ---------------------------------------------------------------------------
// Access: the launch link carries a one-time boot code, traded for a token.
// ---------------------------------------------------------------------------
let token = sessionStorage.getItem("pqc-token") || "";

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
  const host = $("#host");
  host.replaceChildren(
    h("span", { text: info.host.hostname }),
    h("span", { text: info.host.os }),
    info.host.admin ? h("span", { text: "Administrator" }) : h("span", { class: "warn", text: "Not administrator", title: "Run as root or administrator to also check sshd and every user's keys." }),
  );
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
// Mode switch and recent targets
// ---------------------------------------------------------------------------
let kind = "local";

function setMode(k) {
  kind = k;
  const m = MODES[k];
  for (const b of document.querySelectorAll(".modes button")) b.setAttribute("aria-checked", String(b.dataset.kind === k));
  const input = $("#target");
  input.hidden = k === "local";
  $("#git-remotes-option").hidden = k !== "local";
  input.placeholder = m.placeholder || "";
  $("#target-label").textContent = m.label || "";
  $("#run").textContent = m.button;
  $("#hint").textContent = m.hint;
  $("#form-error").hidden = true;
  const recent = JSON.parse(localStorage.getItem("pqc-recent-" + k) || "[]");
  $("#recent").replaceChildren(...recent.map((t) => h("option", { value: t })));
  if (k !== "local") input.focus();
}

function remember(k, target) {
  const key = "pqc-recent-" + k;
  const list = JSON.parse(localStorage.getItem(key) || "[]").filter((t) => t !== target);
  localStorage.setItem(key, JSON.stringify([target, ...list].slice(0, 8)));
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
    for (const d of this.dots) d.removeAttribute("class");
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
// Results
// ---------------------------------------------------------------------------
let run = null; // state of the current audit
let filter = null; // a severity, or null for all

function renderTally() {
  const counts = run ? run.counts : { fix: 0, review: 0, plan: 0, pass: 0 };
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
  if (filter === "pass") showPasses(true);
}

function startRun(ev) {
  run = {
    groups: new Map(), // sev|title -> {li, whereList, meta, n}
    counts: { fix: 0, review: 0, plan: 0, pass: 0 },
    checks: new Map(),
    sections: {},
    started: performance.now(),
    target: ev.target,
    current: "",
  };
  filter = null;
  $("#empty").hidden = true;
  const groups = $("#groups");
  groups.replaceChildren();
  for (const s of SEVS) {
    const count = h("span", { class: "count" });
    const list = s === "pass" ? h("ul", { class: "passes", hidden: true }) : h("ul", { class: "items" });
    const sec = h("section", { class: `group sev-${s}`, "data-sev": s, hidden: true },
      h("h2", {}, LABEL[s], count));
    if (s === "pass") {
      const btn = h("button", { type: "button", class: "toggle-passes", "aria-expanded": "false", onclick: () => showPasses(list.hidden) });
      sec.append(btn);
      run.passToggle = btn;
    }
    sec.append(list);
    groups.append(sec);
    run.sections[s] = { sec, list, count };
  }

  const panel = $("#checks-panel");
  panel.hidden = false;
  $("#checks-title").textContent = ev.target ? `Checking ${ev.target}` : "Checks";
  $("#elapsed").textContent = "";
  $("#checks").replaceChildren(...ev.checks.map((c) => {
    const li = h("li", { class: "pending" }, h("span", { class: "st", "aria-hidden": "true" }), h("span", { class: "name", text: c.title }));
    run.checks.set(c.id, { li, title: c.title, sevs: { fix: 0, review: 0, plan: 0, pass: 0 } });
    return li;
  }));
  lattice.reset();
  lattice.scanning(true);
  renderTally();
  updateHeadline();
}

function showPasses(open) {
  const { list } = run.sections.pass;
  list.hidden = !open;
  updatePassToggle();
}

function updatePassToggle() {
  const { list } = run.sections.pass;
  const n = run.counts.pass;
  run.passToggle.textContent = list.hidden ? `Show ${n} passed ${n === 1 ? "check" : "checks"}` : "Hide passed checks";
  run.passToggle.setAttribute("aria-expanded", String(!list.hidden));
}

function bump(sev, checkId) {
  const c = run.checks.get(checkId);
  if (c) c.sevs[sev]++;
  lattice.add(sev);
}

function addFinding(ev) {
  const key = ev.sev + "|" + ev.title;
  let g = run.groups.get(key);
  const sec = run.sections[ev.sev];
  if (!g) {
    const id = "f" + run.groups.size;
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
    g = { li, whereList, meta, n: 0, head, body };
    run.groups.set(key, g);
    run.counts[ev.sev]++;
    sec.count.textContent = String(sec.list.children.length);
    renderTally();
  }
  g.n++;
  g.whereList.append(h("li", { text: ev.where }));
  g.meta.textContent = g.n === 1 ? "1 place" : `${g.n} places`;
  bump(ev.sev, ev.check);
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

function addPass(ev) {
  const sec = run.sections.pass;
  sec.list.append(h("li", { text: ev.text }));
  sec.sec.hidden = false;
  run.counts.pass++;
  sec.count.textContent = String(run.counts.pass);
  updatePassToggle();
  renderTally();
  bump("pass", ev.check);
}

function addNote(ev) {
  const c = run.checks.get(ev.check);
  if (c) c.li.append(h("span", { class: "note", text: ev.text }));
}

function checkState(ev) {
  const c = run.checks.get(ev.check);
  if (!c) return;
  c.li.className = ev.state;
  if (ev.state === "running") {
    run.current = c.title;
    updateHeadline();
  } else {
    const worst = SEVS.find((s) => s !== "pass" && c.sevs[s]);
    if (worst) c.li.classList.add("has-" + worst);
    const parts = SEVS.filter((s) => c.sevs[s]).map((s) => `${c.sevs[s]} ${LABEL[s].toLowerCase()}`);
    const hasNotes = c.li.querySelector(".note");
    if (parts.length || !hasNotes) {
      c.li.querySelector(".name").after(h("span", { class: "counts", text: parts.length ? parts.join(", ") : "Nothing to report" }));
    }
  }
}

function updateHeadline(summary, stopped) {
  const name = run.target || "this computer";
  const hl = $("#headline");
  const lede = $("#lede");
  if (!summary) {
    hl.textContent = run.current ? `Checking ${run.current.toLowerCase()}…` : `Auditing ${name}…`;
    lede.textContent = "Results appear below as each check finishes.";
    return;
  }
  const { fix, review, plan } = summary;
  if (stopped) hl.textContent = `Stopped. Partial results for ${name}.`;
  else if (fix) hl.textContent = `${fix} ${fix === 1 ? "thing" : "things"} to fix on ${name}.`;
  else if (review) hl.textContent = `Nothing urgent on ${name}. ${review} to review.`;
  else hl.textContent = `${name} meets the guidance today.`;
  const bits = [];
  if (fix) bits.push("Start with the must-fix items: each one shows where it was found and the exact change to make.");
  if (plan) bits.push(`${plan} ${plan === 1 ? "item is" : "items are"} fine today but quantum-vulnerable, so keep ${plan === 1 ? "it" : "them"} on your migration list.`);
  if (!bits.length) bits.push("Run it again after changes, or scan another server.");
  lede.textContent = bits.join(" ");
}

function finish(summary, stopped) {
  lattice.scanning(false);
  lattice.settle();
  for (const c of run.checks.values()) if (c.li.classList.contains("running")) c.li.className = "pending";
  const secs = ((performance.now() - run.started) / 1000).toFixed(1);
  $("#elapsed").textContent = stopped ? `Stopped after ${secs}s` : `Finished in ${secs}s`;
  const s = summary || run.counts;
  updateHeadline(s, stopped);
  // Open the first must-fix finding so the next step is visible.
  const firstFix = run.sections.fix.list.querySelector(".f-head");
  if (firstFix && !stopped) firstFix.click();
  setRunning(false);
}

// ---------------------------------------------------------------------------
// Running an audit: the response is newline-delimited JSON, read as it arrives.
// ---------------------------------------------------------------------------
let controller = null;
let scanning = Promise.resolve(); // the current scan(), so Quit can wait for it to unwind

function setRunning(on) {
  const btn = $("#run");
  btn.classList.toggle("stop", on);
  btn.textContent = on ? "Stop" : MODES[kind].button;
  for (const b of document.querySelectorAll(".modes button")) b.disabled = on;
  $("#target").disabled = on;
  $("#git-remotes").disabled = on;
}

async function scan() {
  if (controller) { controller.abort(); return; }
  const target = $("#target").value.trim();
  const err = $("#form-error");
  err.hidden = true;
  if (kind !== "local" && !target) {
    err.textContent = kind === "ssh" ? "Enter an SSH server address, such as git.example.com." : "Enter a website address, such as example.com.";
    err.hidden = false;
    $("#target").focus();
    return;
  }
  controller = new AbortController();
  setRunning(true);
  let summary = null, stopped = false;
  try {
    const res = await api("api/scan", { method: "POST", body: JSON.stringify({ kind, target, options: { gitRemotes: kind === "local" && $("#git-remotes").checked } }), signal: controller.signal });
    if (!res) return;
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      err.textContent = body.error || "The audit could not start.";
      err.hidden = false;
      return;
    }
    if (kind !== "local") remember(kind, target);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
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
        switch (ev.type) {
          case "start": startRun(ev); break;
          case "check": checkState(ev); break;
          case "finding": addFinding(ev); break;
          case "pass": addPass(ev); break;
          case "note": addNote(ev); break;
          case "done": summary = ev.summary; break;
        }
      }
    }
  } catch (e) {
    if (e.name === "AbortError") stopped = true;
    else { err.textContent = "Lost contact with PQC Audit. Is it still running in the terminal?"; err.hidden = false; }
  } finally {
    controller = null;
    if (run && (summary || stopped)) finish(summary, stopped);
    else setRunning(false);
  }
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
  $("#scan-form").addEventListener("submit", (e) => { e.preventDefault(); if (controller) scan(); else scanning = scan(); });
  boot();
});
