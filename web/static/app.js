"use strict";

// Severities in order of urgency, and the words the page uses for them.
const SEVS = ["fix", "review", "plan", "pass"];
const LABEL = { fix: "Must fix", review: "Should review", plan: "Plan for later", pass: "Passed" };
// Who can fix a finding (the "who" field the server sends).
const WHO = { you: "You can fix", ca: "Certificate authority", publisher: "Publisher", vendor: "Vendor", others: "Their admins" };
// What each mode in the header switch audits, and its labels.
const MODES = {
  local: {
    button: "Run audit",
    hint: "Checks SSH, git, TLS libraries and server settings, listening TLS services, VPNs, certificates, package and firmware signing keys, GPG, age and Kerberos.",
  },
  ssh: {
    button: "Scan servers",
    one: "Scan server",
    noun: "servers",
    placeholder: "git.example.com, user@host:2222",
    label: "SSH servers",
    hint: "Reads each server's offered algorithms and host keys. No login is attempted. Separate several servers with spaces, commas or new lines.",
  },
  tls: {
    button: "Scan sites",
    one: "Scan website",
    noun: "sites",
    placeholder: "example.com, smtp://mail.example.com",
    label: "Sites",
    hint: "Checks TLS versions, post-quantum key exchange, cipher suites and the certificate. For mail and databases use smtp://, imap://, pop3://, ftp://, postgres:// or ldap://. Separate several with spaces, commas or new lines.",
  },
};
const PARALLEL = 4; // remote targets scanned at once
// Findings that mean a remote target was never audited.
const UNREACHABLE = ["Could not reach the SSH server", "Could not connect over TLS"];
const WHERE_SHOWN = 5; // places listed before "Show N more"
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

// icon returns a sprite icon; a severity name also colors it.
function icon(name) {
  const s = svgEl("svg", { class: `ico${SEVS.includes(name) ? " sev-" + name : ""}`, "aria-hidden": "true" });
  s.append(svgEl("use", { href: "icons.svg#" + name }));
  return s;
}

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
// Browser storage can be blocked (private mode), full, or hold bad data;
// none of that may break an audit, so every use goes through these.
// ---------------------------------------------------------------------------
const store = {
  get(key, fallback) {
    try {
      const v = JSON.parse(localStorage.getItem(key));
      return v ?? fallback;
    } catch {
      return fallback;
    }
  },
  set(key, value) {
    try {
      localStorage.setItem(key, JSON.stringify(value));
    } catch { /* blocked or full: the feature just doesn't persist */ }
  },
  // prune keeps the newest `keep` comparison snapshots.
  prune(prefix, keep) {
    try {
      const keys = Object.keys(localStorage).filter((k) => k.startsWith(prefix));
      keys.sort((a, b) => (store.get(b, {}).at || 0) - (store.get(a, {}).at || 0));
      for (const k of keys.slice(keep)) localStorage.removeItem(k);
    } catch { /* ignore */ }
  },
};

// ---------------------------------------------------------------------------
// Theme: dark by default, saved when switched (theme.js applies it early).
// ---------------------------------------------------------------------------
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("pqc-theme", t); } catch { /* private mode */ }
  syncThemeButtons();
}

function syncThemeButtons() {
  const t = document.documentElement.dataset.theme;
  for (const b of document.querySelectorAll("[data-set-theme]")) b.setAttribute("aria-pressed", String(b.dataset.setTheme === t));
}

// ---------------------------------------------------------------------------
// Access: the launch link carries a one-time boot code, traded for a token.
// ---------------------------------------------------------------------------
let token = sessionStorage.getItem("pqc-token") || "";
let hostname = "";
// localID names this computer for the comparison with the last audit. The
// hostname alone isn't enough: WSL and Windows share it (and the browser),
// and an administrator run sees places a normal run can't.
let localID = "";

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
  localID = [info.host.hostname, info.host.os, info.host.admin ? "admin" : "user"].join("|");
  // Which machine, and whether the audit can see everything: only matters
  // when auditing this computer, so it lives in that form.
  $("#machine").replaceChildren(
    `Audits ${info.host.hostname} (${info.host.os}). `,
    info.host.admin
      ? "Running as administrator, so every user and sshd's own settings are included."
      : h("span", { class: "warn", text: "Not running as administrator: sshd's own settings, other users' keys and some folders will be skipped. Start it with sudo to include them." }),
  );
  $("#machine").hidden = kind !== "local";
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

// api calls the server with the token. A 401 means the token is no longer
// valid (PQC Audit restarted), so the page says how to get back in.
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
  $("#target-label").hidden = k === "local";
  $("#target-tools").hidden = k === "local";
  $("#git-remotes-option").hidden = k !== "local";
  $("#machine").hidden = k !== "local" || !hostname;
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

// renderRecent lists recently scanned addresses; clicking one adds it.
function renderRecent() {
  const recent = store.get("pqc-recent-" + kind, []);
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
  const list = store.get(key, []).filter((t) => !targets.includes(t));
  store.set(key, [...targets, ...list].slice(0, 6));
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
    $("#lattice-desc").textContent = `${total} results: ` + SEVS.map((s) => `${counts[s]} ${LABEL[s].toLowerCase()}`).join(", ") + ".";
  },
};

// ---------------------------------------------------------------------------
// A session is one press of the button: one or more targets, whose results
// are merged into one list. Each target's raw events are kept for export
// and for the by-site view.
// ---------------------------------------------------------------------------
let session = null;
let filter = null; // a severity, or null for all

// The tally buttons are made once and updated in place, so keyboard focus
// stays on them while results stream in.
const tallyButtons = {};

function renderTally() {
  const counts = session ? session.counts : { fix: 0, review: 0, plan: 0, pass: 0 };
  for (const s of SEVS) {
    let b = tallyButtons[s];
    if (!b) {
      const num = h("span", { class: "num" });
      b = h("button", {
        type: "button",
        onclick: () => { filter = filter === s ? null : s; if (session) setView("issue"); applyFilter(); renderTally(); },
      }, h("span", { class: "n" }, icon(s), num), h("span", { class: "l", text: LABEL[s] }));
      b.num = num;
      tallyButtons[s] = b;
      $("#tally").append(b);
    }
    b.className = `sev-${s}${counts[s] ? "" : " zero"}`;
    b.num.textContent = String(counts[s]);
    b.setAttribute("aria-pressed", String(filter === s));
    b.title = filter === s ? "Show all results" : `Show only ${LABEL[s].toLowerCase()}`;
  }
}

// showPlaces shows a finding's places: all of them (up to "Show N more"),
// or, while filtering by place, only the ones that match.
function showPlaces(g, matches) {
  g.places.forEach((p, k) => {
    p.el.hidden = matches ? !matches.has(p) : !g.expanded && k >= WHERE_SHOWN;
  });
  if (matches) g.more.hidden = true;
  else updateMore(g);
}

// applyFilter applies the severity filter and the text filter together.
// Text matches a finding's title or its places, never the page's labels.
function applyFilter() {
  if (!session) return;
  const q = $("#filter").value.trim().toLowerCase();
  if (!$("#site-view").hidden) renderSiteView();
  for (const g of session.groups.values()) {
    const titleHit = !q || g.title.includes(q);
    const hits = titleHit ? null : new Set(g.places.filter((p) => p.text.includes(q)));
    const shown = titleHit || hits.size > 0;
    g.li.classList.toggle("filtered-out", !shown);
    showPlaces(g, shown && hits ? hits : null);
  }
  for (const li of document.querySelectorAll(".passes > li, .gone > li")) {
    li.classList.toggle("filtered-out", !!q && !li.textContent.toLowerCase().includes(q));
  }
  for (const sec of document.querySelectorAll(".group")) {
    const sevOut = filter !== null && sec.dataset.sev !== filter;
    const any = sec.querySelector(".finding:not(.filtered-out), .passes > li:not(.filtered-out), .gone > li:not(.filtered-out)");
    sec.classList.toggle("filtered-out", sevOut || (q !== "" && !any));
  }
  // Open folded lists that hold matches; close the ones the filter opened.
  for (const [s, show] of [["plan", showPlan], ["pass", showPasses]]) {
    const list = session.sections[s].list;
    const wanted = filter === s || (q !== "" && !!list.querySelector(":scope > li:not(.filtered-out)"));
    if (wanted && list.hidden) { show(true); session.autoOpened[s] = true; }
    else if (!wanted && session.autoOpened[s]) { show(false); session.autoOpened[s] = false; }
  }
}

// startSession clears the previous results and builds the empty groups,
// side list and dots for a new audit of one or more targets.
function startSession(targets) {
  session = {
    kind,
    targets,
    multi: targets.length > 1,
    runs: targets.map(() => []), // raw events per target
    groups: new Map(), // sev|title -> finding (see addFinding)
    places: new Set(), // sev|title|where, for comparing with the last audit
    counts: { fix: 0, review: 0, plan: 0, pass: 0 },
    planPlaces: 0,
    checks: new Map(), // "i:checkId" or "i" (multi) -> row
    sections: {},
    started: performance.now(),
    done: 0, // targets finished
    total: 0, // checks in a single-target audit
    checksDone: 0,
    current: "",
    site: null,
    coverage: new Set(), // notes about parts that were skipped
    failed: new Map(), // target index -> why it couldn't be checked
    gitRemotes: kind === "local" && $("#git-remotes").checked,
    autoOpened: { plan: false, pass: false },
  };
  filter = null;
  $("#filter").value = "";
  $("#empty").hidden = true;
  $("#toolbar").hidden = false;
  $("#download").hidden = true;
  closeDownloadMenu();
  $("#view-toggle").hidden = true;
  $("#compare-sites").hidden = true;
  $("#diff").hidden = true;
  $("#coverage").hidden = true;
  setView("issue");
  const groups = $("#groups");
  groups.replaceChildren();
  for (const s of SEVS) {
    const count = h("span", { class: "count" });
    const list = s === "pass" ? h("ul", { class: "passes", hidden: true }) : h("ul", { class: "items" });
    const sec = h("section", { class: `group sev-${s}`, "data-sev": s, hidden: true }, h("h2", {}, icon(s), LABEL[s], count));
    if (s === "pass") {
      const btn = h("button", { type: "button", class: "linkish toggle-passes", "aria-expanded": "false", onclick: () => showPasses(list.hidden) });
      sec.append(btn);
      session.passToggle = btn;
    }
    if (s === "plan") {
      // Fine-today findings are folded into one line so they don't crowd
      // out the ones to act on.
      list.hidden = true;
      const summary = h("span");
      const btn = h("button", { type: "button", class: "plan-summary", "aria-expanded": "false", onclick: () => showPlan(list.hidden) },
        summary, h("span", { class: "linkish", text: "Show the migration list" }));
      sec.append(btn);
      session.planToggle = { btn, summary };
    }
    sec.append(list);
    groups.append(sec);
    session.sections[s] = { sec, list, count };
  }

  $("#checks-panel").hidden = false;
  $("#elapsed").textContent = "";
  $("#checks-count").textContent = "";
  $("#checks-bar").hidden = true;
  $("#checks").replaceChildren();
  if (session.multi) {
    $("#checks-title").textContent = `${targets.length} ${MODES[kind].noun || "targets"}`;
    $("#checks").append(...targets.map((t, i) => {
      const row = makeRow(t);
      session.checks.set(String(i), row);
      return row.li;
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
    row.title = ev.target;
    row.li.querySelector(".name").textContent = ev.target;
    return;
  }
  $("#checks-title").textContent = ev.target ? `Checking ${ev.target}` : "Checks";
  session.total = ev.checks.length;
  $("#checks").replaceChildren(...ev.checks.map((c) => {
    const row = makeRow(c.title);
    session.checks.set(`${i}:${c.id}`, row);
    return row.li;
  }));
  updateProgress();
}

// makeRow builds a side-panel row: status, name and severity counts on one
// line; notes (if any) fold under it behind an "N notes" toggle.
function makeRow(title) {
  const li = h("li", { class: "pending" },
    h("span", { class: "st", "aria-hidden": "true" }), h("span", { class: "name", text: title }), h("span", { class: "chips" }));
  return { li, title, sevs: { fix: 0, review: 0, plan: 0, pass: 0 }, keys: new Set(), notes: 0 };
}

function addRowNote(row, text) {
  if (!row.noteList) {
    row.noteList = h("ul", { class: "row-notes", hidden: true });
    row.noteBtn = h("button", { type: "button", class: "notes-toggle", "aria-expanded": "false" });
    row.noteBtn.addEventListener("click", () => {
      const open = row.noteList.hidden;
      row.noteList.hidden = !open;
      row.noteBtn.setAttribute("aria-expanded", String(open));
    });
    row.li.append(row.noteBtn, row.noteList);
  }
  row.notes++;
  row.noteList.append(h("li", { text }));
  row.noteBtn.replaceChildren(`${row.notes} ${row.notes === 1 ? "note" : "notes"}`, icon("chevron"));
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

function showPlan(open) {
  const { list } = session.sections.plan;
  list.hidden = !open;
  session.planToggle.btn.setAttribute("aria-expanded", String(open));
  session.planToggle.btn.querySelector(".linkish").textContent = open ? "Hide the migration list" : "Show the migration list";
}

function updatePlanSummary() {
  const n = session.counts.plan, p = session.planPlaces;
  session.planToggle.summary.textContent =
    `Fine today but quantum-vulnerable: ${n} ${n === 1 ? "issue" : "issues"} in ${p} ${p === 1 ? "place" : "places"}.`;
}

// bump counts an issue once per check row (a title found in many places is
// one issue there). Dots are added separately, once per issue overall, so
// they always match the tally.
function bump(sev, i, checkId, key) {
  const row = rowFor(i, checkId);
  if (!row || (key && row.keys.has(key))) return;
  if (key) row.keys.add(key);
  row.sevs[sev]++;
}

// addFinding adds one place where a problem was found. The same title on
// any target joins the same finding; a new finding also adds a dot.
function addFinding(i, ev) {
  const key = ev.sev + "|" + ev.title;
  let g = session.groups.get(key);
  const sec = session.sections[ev.sev];
  if (!g) {
    const id = "f" + session.groups.size;
    const whereList = h("ul", { class: "where" });
    const meta = h("span", { class: "f-meta" });
    const more = h("button", { type: "button", class: "linkish more", hidden: true });
    const body = h("div", { class: "f-body", id, hidden: true },
      ev.why ? h("p", { class: "why", text: ev.why }) : null,
      h("div", {}, h("h3", { text: "Where" }), whereList, more),
      h("div", { class: "fix" }, h("h3", { text: "How to fix" }), renderFix(ev.fix)));
    const chev = icon("chevron");
    chev.classList.add("chev");
    const head = h("button", {
      type: "button", class: "f-head", "aria-expanded": "false", "aria-controls": id,
      onclick: () => {
        const open = head.getAttribute("aria-expanded") !== "true";
        head.setAttribute("aria-expanded", String(open));
        body.hidden = !open;
      },
    }, h("span", { class: "f-title", text: ev.title }),
      h("span", { class: "who" + (ev.who === "you" || !ev.who ? " you" : ""), text: WHO[ev.who] || WHO.you }),
      meta, chev);
    const li = h("li", { class: "finding arrive" }, head, body);
    li.addEventListener("animationend", () => li.classList.remove("arrive"), { once: true });
    sec.list.append(li);
    sec.sec.hidden = false;
    g = { li, whereList, meta, more, n: 0, expanded: false, title: ev.title.toLowerCase(), places: [] };
    more.addEventListener("click", () => {
      g.expanded = !g.expanded;
      showPlaces(g, null);
    });
    session.groups.set(key, g);
    session.counts[ev.sev]++;
    lattice.add(ev.sev);
    sec.count.textContent = String(sec.list.children.length);
    renderTally();
  }
  g.n++;
  // Places are compared with the last audit. "Could not …" findings depend
  // on the network, so they are left out of that.
  const place = JSON.stringify([ev.sev, ev.title, stable(ev.where)]);
  if (!ev.title.startsWith("Could not")) session.places.add(place);
  else session.unreachable = true;
  // A remote target that couldn't be reached was not audited: count it with
  // the failed ones, so the headline doesn't say "Nothing urgent".
  if (session.kind !== "local" && UNREACHABLE.includes(ev.title)) session.failed.set(i, ev.where);
  const placeEl = h("li", { text: ev.where, "data-place": place, hidden: !g.expanded && g.n > WHERE_SHOWN });
  g.places.push({ el: placeEl, text: ev.where.toLowerCase() });
  g.whereList.append(placeEl);
  g.meta.textContent = g.n === 1 ? "1 place" : `${g.n} places`;
  updateMore(g);
  if (ev.sev === "plan") {
    session.planPlaces++;
    updatePlanSummary();
  }
  bump(ev.sev, i, ev.check, key);
  if ($("#filter").value) applyFilter();
}

function updateMore(g) {
  g.more.hidden = g.n <= WHERE_SHOWN;
  g.more.textContent = g.expanded ? "Show fewer" : `Show ${g.n - WHERE_SHOWN} more`;
  g.more.setAttribute("aria-expanded", String(g.expanded));
}

// stable drops parts of a place that change on every run (timestamps in
// error messages), so the comparison with the last audit isn't fooled.
function stable(where) {
  return where.replace(/\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)?/g, "");
}

function codeBlock(src) {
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
  return h("div", { class: "code" }, h("pre", {}, h("code", { text: src })), btn);
}

// renderFix turns fix text into steps: a prose line starts a step and the
// indented (command) lines after it are its code. A prose line that
// continues the previous sentence is joined to it. Steps are numbered only
// when they are a sequence of commands; otherwise they read as paragraphs.
function renderFix(text) {
  const steps = [];
  for (const line of (text || "").split("\n")) {
    const last = steps[steps.length - 1];
    if (line.startsWith("    ")) {
      if (!last) steps.push({ text: "", code: [line.slice(4)] });
      else last.code.push(line.slice(4));
    } else if (line.trim()) {
      if (last && !last.code.length && !/[.:!?]$/.test(last.text)) last.text += " " + line.trim();
      else steps.push({ text: line.trim(), code: [] });
    }
  }
  const parts = (s) => [s.text ? h("span", { text: s.text }) : null, s.code.length ? codeBlock(s.code.join("\n")) : null];
  const sequence = steps.length > 1 && steps.filter((s) => s.code.length).length > 1;
  if (!sequence) return h("div", {}, steps.flatMap(parts));
  return h("ol", { class: "steps" }, steps.map((s) => h("li", {}, ...parts(s))));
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
  lattice.add("pass");
  if ($("#filter").value) applyFilter();
}

// Notes that say part of the audit was skipped change how far the results
// can be trusted, so they go in one callout above the findings.
const COVERAGE = /^Not running as administrator|^Could not read/i;

function addNote(i, ev) {
  if (COVERAGE.test(ev.text)) {
    session.coverage.add(ev.text);
    const box = $("#coverage");
    box.replaceChildren(icon("review"), h("div", {},
      h("strong", { text: "Partial audit. " }),
      "Some things could not be checked, so problems there would not show up here:",
      h("ul", {}, [...session.coverage].map((t) => h("li", { text: t })))));
    box.hidden = false;
    if (!session.multi) {
      const row = rowFor(i, ev.check);
      if (row) row.skipped = true;
    }
  }
  if (session.multi) return; // per-check notes don't fit the per-target list
  const row = rowFor(i, ev.check);
  if (row) addRowNote(row, ev.text);
}

function worstOf(sevs) {
  return SEVS.find((s) => s !== "pass" && sevs[s]) || "pass";
}

// markDone sets a side-list row's icon and counts once its check or target
// is finished, or says why it could not be checked.
function markDone(row, failure) {
  row.li.className = "done" + (row.skipped ? " skipped" : "");
  const chips = row.li.querySelector(".chips");
  const found = SEVS.filter((s) => row.sevs[s]);
  const status = row.li.querySelector(".st, .ico");
  // A check that found nothing at all gets a neutral mark, not a green check.
  if (failure) status.replaceWith(icon("review"));
  else if (found.length) status.replaceWith(icon(worstOf(row.sevs)));
  else status.className = "st empty";
  if (failure) {
    chips.replaceChildren();
    row.li.append(h("span", { class: "failure", text: "Could not be checked: " + sentence(failure) }));
    return;
  }
  if (!found.length) {
    chips.replaceChildren(h("span", { class: "none", text: "Nothing found" }));
    return;
  }
  chips.setAttribute("aria-label", found.map((s) => `${row.sevs[s]} ${LABEL[s].toLowerCase()}`).join(", "));
  chips.setAttribute("role", "img");
  chips.replaceChildren(...found.map((s) => h("span", { class: "chip" }, icon(s), String(row.sevs[s]))));
}

// checkState follows a check from running to done (single-target audits).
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
    session.checksDone++;
    updateProgress();
  }
}

function updateProgress() {
  const done = session.multi ? session.done : session.checksDone;
  const total = session.multi ? session.targets.length : session.total;
  if (!total) return;
  $("#checks-count").textContent = `${done} of ${total}`;
  $("#checks-bar").value = done;
  $("#checks-bar").max = total;
  $("#checks-bar").hidden = done >= total;
}

// targetDone counts a target as finished; in a multi-target audit it also
// marks the target's row.
function targetDone(i) {
  session.done++;
  if (session.multi) {
    updateProgress();
    const row = session.checks.get(String(i));
    if (row) markDone(row, session.failed.get(i));
  }
  updateHeadline();
}

// sentence ends a message from the server with a full stop.
const sentence = (msg) => /[.!?]$/.test(msg) ? msg : msg + ".";

function sessionName() {
  if (session.multi) return `${session.targets.length} ${MODES[session.kind].noun || "targets"}`;
  return session.kind === "local" ? hostname || "this computer" : session.targets[0];
}

// updateHeadline writes the headline and the line under it: progress while
// the audit runs, then a summary, or why nothing could be checked.
function updateHeadline(summary, stopped) {
  const name = sessionName();
  const hl = $("#headline");
  const lede = $("#lede");
  if (!summary) {
    if (session.multi) hl.textContent = `Scanning ${Math.min(session.done + 1, session.targets.length)} of ${session.targets.length} ${MODES[session.kind].noun}…`;
    else hl.textContent = session.current ? `Checking ${session.current.toLowerCase()}…` : `Auditing ${name}…`;
    const done = session.multi ? session.done : session.checksDone;
    const total = session.multi ? session.targets.length : session.total;
    lede.textContent = total
      ? `${done} of ${total} ${session.multi ? MODES[session.kind].noun : "checks"} done. Results appear below as they come in.`
      : "Results appear below as each check finishes.";
    return;
  }
  const { fix, review, plan } = summary;
  const on = session.multi ? "across" : "on";
  const failed = session.failed.size;
  if (failed === session.targets.length && !stopped) {
    hl.textContent = session.multi ? `None of the ${name} could be checked.` : `Could not audit ${name}.`;
    lede.textContent = sentence([...session.failed.values()][0]) + " Check the address and try again.";
    return;
  }
  if (stopped) hl.textContent = `Stopped. Partial results for ${name}.`;
  else if (fix) hl.textContent = `${fix} ${fix === 1 ? "thing" : "things"} to fix ${on} ${name}.`;
  else if (review) hl.textContent = `Nothing urgent ${on} ${name}. ${review} to review.`;
  else hl.textContent = `${session.multi ? "All " + name : name} ${session.multi ? "meet" : "meets"} the guidance today.`;
  const bits = [];
  if (fix) bits.push("Start with the must-fix items: each says where, who can fix it and the exact change.");
  if (plan) bits.push(`${plan} ${plan === 1 ? "item is" : "items are"} fine today but quantum-vulnerable, so keep ${plan === 1 ? "it" : "them"} on your migration list.`);
  if (!bits.length) bits.push("Run it again after changes, or scan another server.");
  if (failed) bits.unshift(`${failed} of ${session.targets.length} could not be checked; see the list on the right.`);
  lede.textContent = bits.join(" ");
}

// ---------------------------------------------------------------------------
// By site: one row per target, one column per key requirement, built from
// each target's findings and inventory records.
// ---------------------------------------------------------------------------
const cell = (state, text) => ({ state, text });
const SHORT_GROUP = { CurveP256: "P-256", CurveP384: "P-384", CurveP521: "P-521" };

// keyCell rates a key for the By site grid. It mirrors KeyInfo.Rate in
// internal/audit/keys.go: keep the two in step.
function keyCell(a) {
  const name = a.algorithm === "ECDSA" ? "ECDSA " + a.curve : a.size ? `${a.algorithm} ${a.size}` : a.algorithm;
  if (/ML-DSA/.test(a.algorithm)) return cell("pass", name);
  const weak = a.algorithm === "DSA" || (a.algorithm === "RSA" && a.size < 3072) || (a.algorithm === "ECDSA" && a.curve === "P-256");
  return cell(weak ? "fix" : "plan", name);
}

// SITE_COLUMNS are the By site grid's columns for each kind of target.
// cells() turns one target's findings (f tests for a title prefix) and
// inventory records into a {state, text} per column.
const SITE_COLUMNS = {
  tls: {
    names: ["Post-quantum key exchange", "ML-KEM-1024 (CNSA 2.0)", "TLS 1.3", "TLS 1.0 and 1.1 off", "Forward secrecy only", "Certificate key"],
    cells(f, assets) {
      const proto = assets.find((a) => a.kind === "protocol") || {};
      const cert = assets.find((a) => a.kind === "certificate");
      const kx = proto.keyExchange || [], vers = proto.versions || [];
      const pq = kx.filter((k) => /MLKEM/i.test(k));
      const old = ["TLS 1.0", "TLS 1.1"].filter((v) => vers.includes(v)).map((v) => v.slice(4));
      const noFS = f("Cipher suites without forward secrecy"), broken = f("Broken ciphers");
      const certCell = cert ? keyCell(cert) : cell("review", "None");
      if (cert && f("Certificate has expired")) {
        certCell.text += ", expired";
        certCell.state = "fix";
      }
      return [
        pq.length ? cell("pass", pq[0]) : cell("fix", kx[0] ? "No, " + (SHORT_GROUP[kx[0]] || kx[0]) : "No"),
        kx.includes("SecP384r1MLKEM1024") ? cell("pass", "Yes") : pq.length ? cell("plan", "768 only") : cell("fix", "No"),
        vers.includes("TLS 1.3") ? cell("pass", "Yes") : cell("fix", "No"),
        old.length ? cell("fix", old.join(" and ") + " accepted") : cell("pass", "Yes"),
        noFS || broken ? cell("fix", [noFS && "RSA key exchange", broken && "RC4 or 3DES"].filter(Boolean).join(", ")) : cell("pass", "Yes"),
        certCell,
      ];
    },
  },
  ssh: {
    names: ["Post-quantum key exchange", "Weak key exchange off", "Ciphers", "MACs", "Host keys", "SSH software"],
    cells(f, assets) {
      const proto = assets.find((a) => a.kind === "protocol") || {};
      const kx = proto.keyExchange || [];
      const mlkem = kx.find((k) => k.includes("mlkem")), sntrup = kx.find((k) => k.includes("sntrup"));
      const hostKeys = assets.filter((a) => a.kind === "key").map(keyCell);
      const worst = SEVS.find((s) => hostKeys.some((c) => c.state === s)) || "review";
      const banner = (proto.versions || [""])[0].replace(/^SSH-2\.0-/, "");
      return [
        mlkem ? cell("pass", mlkem.replace(/-sha\d+$/, "")) : sntrup ? cell("review", "sntrup761 only") : cell("fix", "No"),
        f("Weak key exchange allowed") ? cell("fix", "SHA-1 or small groups") : cell("pass", "Yes"),
        f("Weak ciphers allowed") ? cell("fix", "Weak ones offered") : cell("pass", "OK"),
        f("Weak MACs allowed") ? cell("fix", "Weak ones offered") : f("Legacy MACs") ? cell("plan", "SHA-1 offered") : cell("pass", "OK"),
        cell(f("Remote server signs with RSA SHA-1") ? "fix" : worst, hostKeys.map((c) => c.text).join(", ") || "Unknown"),
        // Only OpenSSH versions are rated; other servers (GitLab-SSHD, GitHub's) are shown as they name themselves.
        f("OpenSSH is too old") ? cell("fix", banner) : f("OpenSSH does not support ML-KEM") ? cell("review", banner)
          : banner.startsWith("OpenSSH_") ? cell("pass", banner) : cell("none", banner ? banner + " (not rated)" : "Unknown"),
      ];
    },
  },
};

// siteRows builds one grid row per target, worst first. Targets that could
// not be checked, or were stopped, are marked rather than rated.
function siteRows() {
  const spec = SITE_COLUMNS[session.kind];
  return session.runs.map((events, i) => {
    const start = events.find((e) => e.type === "start");
    const findings = events.filter((e) => e.type === "finding");
    const assets = events.filter((e) => e.type === "asset").map((e) => e.asset);
    const f = (prefix) => findings.some((x) => x.title.startsWith(prefix));
    const fixTitles = new Set(findings.filter((x) => x.sev === "fix").map((x) => x.title));
    const unreachable = f("Could not reach") || f("Could not connect");
    const finished = events.some((e) => e.type === "done");
    const missing = session.failed.get(i) || (!finished ? "Stopped before it finished" : "");
    const top = [...new Map(findings.filter((x) => x.sev === "fix" || x.sev === "review").map((x) => [x.title, x])).values()]
      .sort((a, b) => SEVS.indexOf(a.sev) - SEVS.indexOf(b.sev)).slice(0, 3);
    return {
      i,
      name: start?.target || session.targets[i],
      fix: missing || unreachable ? 0 : fixTitles.size,
      checked: !missing && !unreachable,
      cells: missing ? spec.names.map((_, k) => cell("none", k ? "" : "Not checked: " + missing))
        : unreachable ? spec.names.map((_, k) => cell("review", k ? "" : "Could not connect"))
          : spec.cells(f, assets),
      top,
    };
  }).sort((a, b) => b.fix - a.fix || a.name.localeCompare(b.name));
}

// renderSiteView draws the By site grid and the selected target's
// three most important changes.
function renderSiteView() {
  const spec = SITE_COLUMNS[session.kind];
  const q = $("#filter").value.trim().toLowerCase();
  const rows = siteRows().filter((r) => !q || r.name.toLowerCase().includes(q));
  if (!rows.length) {
    $("#site-view").replaceChildren(h("p", { class: "hint", text: `No ${MODES[session.kind].noun} match "${q}".` }));
    return;
  }
  const checked = rows.filter((r) => r.checked);
  if (session.site == null) session.site = rows[0].i;
  const sel = rows.find((r) => r.i === session.site) || rows[0];
  const cellEl = (c) => h("td", {}, h("span", { class: "cell" }, c.state === "none" ? null : icon(c.state), h("span", { text: c.text })));
  const table = h("table", { class: "site-grid" },
    h("thead", {}, h("tr", {}, h("th", { scope: "col", text: MODES[session.kind].label || "Target" }),
      spec.names.map((n) => h("th", { scope: "col", text: n })), h("th", { scope: "col", class: "num", text: "Must fix" }))),
    h("tbody", {}, rows.map((r) => h("tr", { class: r.i === sel.i ? "selected" : null },
      h("th", { scope: "row" }, h("button", {
        type: "button", class: "site", text: r.name, "aria-pressed": String(r.i === sel.i), "data-i": String(r.i),
        onclick: () => {
          session.site = r.i;
          renderSiteView();
          $(`.site-grid .site[data-i="${r.i}"]`)?.focus(); // the grid was rebuilt
        },
      })),
      r.cells.map(cellEl),
      h("td", { class: "num", text: r.checked ? String(r.fix) : "—" })))),
    h("tfoot", {}, h("tr", {}, h("th", { scope: "row", text: `Across ${checked.length} checked` }),
      spec.names.map((_, k) => {
        const rated = checked.filter((r) => r.cells[k].state !== "none");
        return h("td", { text: rated.length ? `${rated.filter((r) => r.cells[k].state === "pass").length} of ${rated.length}` : "—" });
      }),
      h("td", { class: "num", text: String(checked.reduce((a, r) => a + r.fix, 0)) }))));
  const detail = h("section", { class: "site-detail", "aria-live": "polite" },
    h("h3", { text: sel.top.length ? `${sel.name}: change these first` : `${sel.name}: nothing to fix or review` }),
    sel.top.length ? h("ul", {}, sel.top.map((x) => h("li", {},
      h("strong", {}, icon(x.sev), x.title), h("span", { text: x.why || "" })))) : null);
  $("#site-view").replaceChildren(h("div", { class: "grid-wrap" }, table), detail);
}

function setView(v) {
  for (const b of document.querySelectorAll("[data-view]")) b.setAttribute("aria-pressed", String(b.dataset.view === v));
  $("#groups").hidden = v !== "issue";
  $("#site-view").hidden = v !== "site";
  // The grid needs the width; the side list would only repeat it.
  $(".results-body").classList.toggle("wide", v === "site");
  if (v === "site" && session) renderSiteView();
}

// After a multi-target scan the side list shows the targets worst first.
function sortTargetList() {
  const rows = [...session.checks.values()].sort((a, b) => b.sevs.fix - a.sevs.fix || b.sevs.review - a.sevs.review);
  $("#checks").replaceChildren(...rows.map((r) => r.li));
  $("#checks-title").textContent = `${MODES[session.kind].label}, worst first`;
}

// ---------------------------------------------------------------------------
// Comparing with the last audit of the same targets
// ---------------------------------------------------------------------------
function sessionKey() {
  // The git-servers option adds places, so audits with and without it are
  // compared separately.
  const targets = session.kind === "local" ? [localID + (session.gitRemotes ? "|git" : "")] : [...session.targets].sort();
  return "pqc-last-" + session.kind + ":" + targets.join(",");
}

// compareWithLast marks what is new and what was fixed since the last
// complete audit of the same targets. Incomplete audits are not compared,
// and not saved, so a network hiccup never shows up as "fixed".
function compareWithLast() {
  if (session.failed.size || session.unreachable) return;
  const key = sessionKey();
  const prev = store.get(key, null);
  store.set(key, { v: 2, at: Date.now(), places: [...session.places] });
  store.prune("pqc-last-", 30);
  if (!prev || prev.v !== 2 || !Array.isArray(prev.places)) return;
  const before = new Set(prev.places);
  const fresh = [...session.places].filter((p) => !before.has(p));
  const gone = prev.places.filter((p) => !session.places.has(p));
  for (const p of fresh) {
    for (const li of document.querySelectorAll(".where li")) if (li.dataset.place === p) li.classList.add("new-place");
  }
  const when = new Date(prev.at).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  const diff = $("#diff");
  if (!fresh.length && !gone.length) {
    diff.replaceChildren(`No changes since the last audit on ${when}.`);
  } else {
    diff.replaceChildren(`Since the last audit on ${when}: `,
      h("span", { class: "new", text: `${fresh.length} new` }), ", ",
      h("span", { class: "fixed", text: `${gone.length} fixed` }), ".");
  }
  diff.hidden = false;
  if (gone.length) {
    const list = h("ul", { class: "gone" }, gone.map((p) => {
      const [, title, where] = JSON.parse(p);
      return h("li", {}, h("strong", { text: title }), " ", where);
    }));
    $("#groups").append(h("section", { class: "group sev-gone", "data-sev": "gone" },
      h("h2", {}, icon("pass"), "Fixed since the last audit", h("span", { class: "count", text: String(gone.length) })), list));
  }
}

// finish settles the page once every target is done or the audit was
// stopped: dots, headline, comparison, export and view switch.
function finish(stopped) {
  lattice.scanning(false);
  lattice.settle();
  for (const row of session.checks.values()) if (row.li.classList.contains("running")) row.li.className = "pending";
  const secs = ((performance.now() - session.started) / 1000).toFixed(1);
  const n = session.multi ? session.targets.length : session.total;
  const what = `${n} ${session.multi ? MODES[session.kind].noun : n === 1 ? "check" : "checks"}`;
  const skipped = [...session.checks.values()].filter((r) => r.skipped).length;
  const failed = session.failed.size;
  $("#elapsed").textContent = stopped ? `Stopped after ${secs}s.`
    : `${what} in ${secs}s` + (failed ? `, ${failed} could not be checked.` : skipped ? `, ${skipped} partly skipped (see the notes).` : ".");
  $("#checks-bar").hidden = true;
  updateHeadline(session.counts, stopped);
  if (!stopped) compareWithLast();
  const hasResults = session.runs.some((r) => r.length);
  $("#download").hidden = !hasResults;
  if (session.multi && session.kind !== "local" && hasResults) {
    $("#view-toggle").hidden = false;
    $("#compare-sites").hidden = false;
    $("#compare-sites").textContent = `Compare ${MODES[session.kind].noun} side by side`;
    sortTargetList();
  }
  // Open the first must-fix finding so the next step is visible.
  const firstFix = session.sections.fix.list.querySelector(".f-head");
  if (firstFix && !stopped && !document.querySelector('.f-head[aria-expanded="true"]')) firstFix.click();
  applyFilter();
  setRunning(false);
}

// ---------------------------------------------------------------------------
// Download: the page sends back the events it received; the server renders
// them as PDF, CSV or JSON. The menu closes on Escape, a click elsewhere, or
// a choice, and gives focus back to its button.
// ---------------------------------------------------------------------------
function openDownloadMenu() {
  $("#download-menu").hidden = false;
  $("#download-btn").setAttribute("aria-expanded", "true");
  $("#download-menu button").focus();
}

function closeDownloadMenu(refocus) {
  if ($("#download-menu").hidden) return;
  $("#download-menu").hidden = true;
  $("#download-btn").setAttribute("aria-expanded", "false");
  if (refocus) $("#download-btn").focus();
}

// reportRuns is every target's events for a download. A target that
// failed before sending anything gets a "could not" finding, and one that
// never started (the scan was stopped) a bare start, so the report covers
// the same targets as the page.
function reportRuns() {
  return session.runs.map((events, i) => {
    if (events.length) return events;
    const target = session.targets[i];
    const start = { type: "start", kind: session.kind, target };
    const why = session.failed.get(i);
    if (!why) return [start];
    const title = session.kind === "ssh" ? UNREACHABLE[0] : UNREACHABLE[1];
    return [start,
      { type: "finding", sev: "review", title, where: `${target} (${why})`, fix: "Check the address and try again." },
      { type: "done", summary: { fix: 0, review: 1, plan: 0, pass: 0 } }];
  });
}

async function exportReport(format, btn) {
  btn.disabled = true;
  try {
    const res = await api("api/report?format=" + format, { method: "POST", body: JSON.stringify({ runs: reportRuns() }) });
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
  } catch {
    showBanner("The report could not be downloaded. Is PQC Audit still running?");
  } finally {
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// Running audits: each response is newline-delimited JSON, read as it arrives.
// ---------------------------------------------------------------------------
let controller = null;
let scanning = Promise.resolve(); // the current scan(), so Quit can wait for it to unwind

// setRunning locks the controls while an audit runs; Run becomes Stop.
function setRunning(on) {
  const btn = $("#run");
  btn.classList.toggle("stop", on);
  if (on) btn.textContent = "Stop";
  for (const b of document.querySelectorAll(".modes button")) b.disabled = on;
  $("#target").disabled = on;
  $("#git-remotes").disabled = on;
  $("#target-file").disabled = on;
  for (const b of document.querySelectorAll("#recent button")) b.disabled = on;
  if (!on) updateRunLabel();
}

// runOne streams one target's audit into the session. It throws if the
// audit can't start, is stopped, or the stream ends early.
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
  const handle = (line) => {
    if (!line.trim()) return;
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      return; // a garbled line: skip it rather than abandon the stream
    }
    session.runs[i].push(ev);
    switch (ev.type) {
      case "start": onStart(i, ev); break;
      case "check": checkState(i, ev); break;
      case "finding": addFinding(i, ev); break;
      case "pass": addPass(i, ev); break;
      case "note": addNote(i, ev); break;
      case "done": finished = true; break;
      // "asset" events feed the export and the by-site view.
    }
  };
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      handle(buf.slice(0, nl));
      buf = buf.slice(nl + 1);
    }
  }
  handle(buf + dec.decode());
  if (!finished) throw new Error("The connection to PQC Audit closed before this audit finished.");
  targetDone(i);
}

// scan runs an audit of every address, up to PARALLEL at a time. A target
// that fails is recorded, not fatal: the others still run.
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
        session.failed.set(i, e.message);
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
  $(".modes").remove();
  $("#banner").hidden = true;
  $("main").replaceChildren(h("section", { class: "stopped" },
    h("h1", { text: "PQC Audit has stopped." }),
    h("p", { text: "You can close this tab. Run pqc-audit again to start a new audit." })));
}

document.addEventListener("DOMContentLoaded", () => {
  syncThemeButtons();
  for (const b of document.querySelectorAll("[data-set-theme]")) b.addEventListener("click", () => setTheme(b.dataset.setTheme));
  $("#quit").addEventListener("click", quit);
  lattice.build();
  renderTally();
  setMode("local");
  for (const b of document.querySelectorAll(".modes button")) b.addEventListener("click", () => setMode(b.dataset.kind));
  // Arrow keys move between modes, as in a radio group.
  $(".modes").addEventListener("keydown", (e) => {
    const keys = Object.keys(MODES);
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step || controller) return;
    e.preventDefault();
    const next = keys[(keys.indexOf(kind) + step + keys.length) % keys.length];
    setMode(next);
    $(`.modes [data-kind="${next}"]`).focus();
  });
  const target = $("#target");
  target.addEventListener("input", () => { autosize(); updateRunLabel(); });
  // The buttons beside the box (Stop, Download report) change its width, and
  // so how its text wraps: refit the height whenever the width changes.
  let targetWidth = 0;
  new ResizeObserver(([entry]) => {
    if (entry.contentRect.width !== targetWidth) {
      targetWidth = entry.contentRect.width;
      autosize();
    }
  }).observe(target);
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
  $("#filter").addEventListener("input", applyFilter);
  for (const b of document.querySelectorAll("[data-view]")) b.addEventListener("click", () => setView(b.dataset.view));
  $("#compare-sites").addEventListener("click", () => { setView("site"); $("#site-view").scrollIntoView({ behavior: "smooth", block: "start" }); });
  $("#download-btn").addEventListener("click", () => ($("#download-menu").hidden ? openDownloadMenu() : closeDownloadMenu(true)));
  for (const b of document.querySelectorAll("#download-menu button")) {
    b.addEventListener("click", async () => { await exportReport(b.dataset.format, b); closeDownloadMenu(true); });
  }
  $("#download").addEventListener("keydown", (e) => {
    const items = [...document.querySelectorAll("#download-menu button")];
    const at = items.indexOf(document.activeElement);
    if (e.key === "Escape") closeDownloadMenu(true);
    else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && at >= 0) {
      e.preventDefault();
      items[(at + (e.key === "ArrowDown" ? 1 : items.length - 1)) % items.length].focus();
    }
  });
  document.addEventListener("click", (e) => { if (!$("#download").contains(e.target)) closeDownloadMenu(false); });
  $("#scan-form").addEventListener("submit", (e) => {
    e.preventDefault();
    // The button turns into Stop at once; the second click of a double-click
    // would stop the scan it just started.
    if (controller && performance.now() - session.started < 600) return;
    if (controller) scan();
    else scanning = scan();
  });
  boot().catch(() => showBanner("Could not reach PQC Audit. Is it still running in the terminal?"));
});
