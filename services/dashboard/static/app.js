"use strict";
/* ---------- small helpers. h() builds elements from text only, so a log that contains HTML can never run as code. ---------- */
function make(e, props, kids) {
  for (const [k, v] of Object.entries(props || {})) k.startsWith("on") ? e.addEventListener(k.slice(2), v) : (k in e && !(e instanceof SVGElement)) ? e[k] = v : e.setAttribute(k, v);
  e.append(...kids.flat(9).filter(k => k !== null && k !== undefined && k !== false).map(k => k instanceof Node ? k : String(k)));
  return e;
}
const h = (tag, props, ...kids) => make(document.createElement(tag), props, kids);
const s = (tag, props, ...kids) => make(document.createElementNS("http://www.w3.org/2000/svg", tag), props, kids);
async function api(path, body) {
  const r = await fetch("/api/" + path, body === undefined ? {} : {method: "POST", body: JSON.stringify(body), headers: {"Content-Type": "application/json", "X-Requested-With": "blue-dashboard"}});
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "login" && me) { me = null; draw(); }
  if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : "The request failed (" + r.status + ")");
  return data;
}
const toasts = h("div", {id: "toasts", role: "status"});
document.body.append(toasts);
function toast(text, kind = "") { const t = h("div", {className: "toast " + kind}, text); toasts.append(t); setTimeout(() => t.remove(), 7000); while (toasts.children.length > 4) toasts.firstChild.remove(); }
const time = t => t ? new Date(t).toLocaleTimeString([], {hour12: false}) : "–";
const secs = x => x === null || x === undefined ? "–" : x < 90 ? (+x).toFixed(1) + " s" : (x / 60).toFixed(1) + " min";
const gap = (a, b) => a && b ? (new Date(b) - new Date(a)) / 1000 : null;
const nice = x => (x || "").replaceAll("_", " ");
const Tag = (text, kind = "") => h("span", {className: "tag " + kind}, text);
const Sev = x => h("span", {className: "sev " + x}, x);
const STATUS = {pending_approval: ["waiting for you", "wait"], resolved: ["contained and verified", "good"], contained: ["contained, not verified", "wait"], open: ["open", "bad"], closed: ["closed", ""]};
const Status = x => Tag(...(STATUS[x] || [nice(x), ""]));
const VERB = {block_ip: "Block address", disable_user: "Disable account", isolate_host: "Isolate machine", virtual_patch: "Turn on web firewall rule"};
const Table = (heads, rows) => h("table", {}, heads.some(Boolean) ? h("thead", {}, h("tr", {}, heads.map(x => h("th", {}, x)))) : null, h("tbody", {}, rows));
const Row = cells => h("tr", {}, cells.map(c => h("td", {}, c)));
const app = document.getElementById("app");

/* ---------- state ---------- */
let me = null, page = "room", openId = null, live = null, assets = [], timer = null, search = "", turn = 0, busy = false;
let seenActions = null, later = new Map(), popup = null, lastFeed = 0, lastLevel = null, lastMission = null, lastLogs = 0;
const press = (fn, done) => async ev => {
  const b = ev.currentTarget; b.disabled = true; busy = true;
  try { const r = await fn(); if (done) toast(typeof done === "function" ? done(r) : done, "good"); } catch (err) { toast(err.message, "bad"); }
  busy = false; b.disabled = false; await poll(); if (page !== "room") draw();
};
/* ---------- sounds: made by the browser itself, no audio files ---------- */
let audio = null, siren = null, quiet = false;
const saved = k => { try { return localStorage.getItem(k) !== "off"; } catch { return true; } };
const keep = (k, v) => { try { localStorage.setItem(k, v ? "on" : "off"); } catch { /* private window */ } };
let sound = saved("sound"), voice = saved("voice");
function tone(from, to, at, length, loud = .08, type = "sine") {
  const t = audio.currentTime + at, o = audio.createOscillator(), g = audio.createGain();
  o.type = type; o.frequency.setValueAtTime(from, t); o.frequency.exponentialRampToValueAtTime(to, t + length);
  g.gain.setValueAtTime(.0001, t); g.gain.exponentialRampToValueAtTime(loud, t + .015); g.gain.exponentialRampToValueAtTime(.0001, t + length);
  o.connect(g).connect(audio.destination); o.start(t); o.stop(t + length + .02);
}
const SOUNDS = {
  critical: () => [0, .5, 1].forEach(t => { tone(560, 980, t, .25, .09, "sawtooth"); tone(980, 560, t + .25, .25, .09, "sawtooth"); }),
  decision: () => [660, 880, 660].forEach((f, n) => tone(f, f, n * .2, .18, .1, "triangle")),
  detect: () => { tone(1250, 1180, 0, .5, .09); tone(1250, 1180, .28, .5, .03); },
  blocked: () => { tone(190, 60, 0, .22, .2, "square"); tone(520, 520, .24, .1, .07, "triangle"); tone(780, 780, .35, .22, .07, "triangle"); },
  approve: () => [523, 659, 988].forEach((f, n) => tone(f, f, n * .09, .2, .09, "triangle")),
  reject: () => [260, 180].forEach((f, n) => tone(f, f * .9, n * .16, .2, .11, "square")),
  start: () => { tone(90, 720, 0, .9, .09, "sawtooth"); tone(1040, 1040, .95, .3, .07); },
  clear: () => [392, 494, 587, 784].forEach((f, n) => tone(f, f, n * .13, .7, .06)),
  tick: () => tone(2100, 1500, 0, .025, .018, "square")
};
function play(name) {
  if (!sound) return;
  audio = audio || new AudioContext();
  if (audio.state === "suspended") audio.resume();           // browsers allow sound only after the first click on the page
  SOUNDS[name]();
}
function say(text) {
  if (!voice || !window.speechSynthesis) return;
  const v = speechSynthesis.getVoices().find(x => x.localService && x.lang.startsWith("en"));   // only a voice on this computer, never an online one
  if (!v) return;
  const u = new SpeechSynthesisUtterance(text); u.voice = v; u.rate = 1; speechSynthesis.cancel(); speechSynthesis.speak(u);
}
function alarm(on) {                                          // the siren repeats until somebody decides or silences it
  if (on && !siren && !quiet) { play("critical"); siren = setInterval(() => play("critical"), 5000); }
  if (!on && siren) { clearInterval(siren); siren = null; }
}
function Switch(label, key, get, set) {
  return h("button", {"aria-pressed": get(), onclick: e => { set(!get()); keep(key, get()); e.currentTarget.setAttribute("aria-pressed", get()); e.currentTarget.textContent = `${label}: ${get() ? "on" : "off"}`; if (key === "sound") play("approve"); else if (get()) say("Voice on"); else speechSynthesis.cancel(); }}, `${label}: ${get() ? "on" : "off"}`);
}

/* ---------- live data, every 1.5 seconds ---------- */
async function poll() {
  clearTimeout(timer);
  if (!me) return;
  try {
    live = await api("live");
    document.body.className = "l" + live.level;
    document.title = (live.level < 3 ? "ACT NOW | " : "") + "Blue Team Control Room";
    notice(); paint();
  } catch (err) { if (me) { const p = document.getElementById("conn"); if (p) p.textContent = "Connection lost, retrying"; } }
  timer = setTimeout(poll, 1500);
}
function notice() {
  const first = seenActions === null; seenActions = seenActions || new Map();
  for (const a of live.actions) {
    const old = seenActions.get(a.id); seenActions.set(a.id, a.status);
    if (first || old === a.status) continue;
    if (a.status === "executed" && a.decided_by === "automatic policy") { toast(`Blocked automatically: ${a.target}. ${a.retest?.stopped ? "Re-test passed." : ""}`, "good"); play("blocked"); say("Attacker blocked automatically."); }
    if (a.status === "refused") { toast(`Refused: ${VERB[a.action].toLowerCase()} ${a.target}. ${a.reasons[0]}`, "wait"); play("reject"); }
  }
  const found = live.incidents.reduce((n, i) => n + (i.detections || []).length, 0);
  if (!first && found > (notice.found || 0)) play("detect");
  notice.found = found;
  if (live.numbers.logs > lastLogs && !first && !siren) for (let n = 0; n < Math.min(4, live.numbers.logs - lastLogs); n++) setTimeout(() => play("tick"), n * 130);
  lastLogs = live.numbers.logs;
  if (lastLevel && lastLevel < 4 && live.level >= 4) { play("clear"); say("All attacks contained."); }
  lastLevel = live.level;
  if (lastMission === "playing" && live.mission?.state === "finished") { const n = waiting().length; toast(n ? `Exercise finished. ${n} decision${n > 1 ? "s" : ""} still waiting for you.` : "Exercise finished. Every decision is made.", n ? "wait" : "good"); }
  lastMission = live.mission?.state;
  if (!busy) queue();
}
const rank = i => ["low", "medium", "high", "critical"].indexOf(i.severity);
const pending = i => live.actions.filter(a => a.incident_id === i.incident_id && a.status === "pending_approval");
/* Everything that waits for a person, worst first, then oldest first. Nothing leaves this list until somebody decides. */
const asked = () => live.actions.filter(a => !a.incident_id && a.status === "pending_approval").slice(0, 1).map(a => ({incident_id: null, title: "Action requested by " + (a.decided_by || "an analyst"), severity: "high", target_asset: a.target, criticality_tier: a.tier, detected_at: a.requested_at, detections: [], version: a.id}));
const waiting = () => [...live.incidents, ...asked()].filter(i => pending(i).length).sort((a, b) => rank(b) - rank(a) || new Date(a.detected_at) - new Date(b.detected_at));

/* ---------- pop-up: a human must decide. One window, with a queue behind it. ---------- */
const REMIND = 30000;                                         // "Decide later" hides a decision for 30 seconds, then it comes back
const snoozed = a => (later.get(a.id) || 0) > Date.now();
function queue() {
  const list = waiting();
  if (popup) {
    const now = list.find(i => i.incident_id === popup.id);
    if (now) fillPopup(now, list);
    else { const next = list.find(i => pending(i).some(a => !snoozed(a))); next ? showPopup(next, list) : closePopup(); }
  } else {
    const next = list.find(i => pending(i).some(a => !snoozed(a)));
    if (next) showPopup(next, list);
  }
  for (const i of list) for (const a of pending(i)) if (!announced.has(a.id)) {      // a sound for every new request, also when another one is open
    announced.add(a.id);
    if (i.severity === "critical") { quiet = false; if (!queue.said || Date.now() - queue.said > 6000) { queue.said = Date.now(); say("Critical attack. Your decision is required."); } } else { play("decision"); }
  }
  alarm(Boolean(popup) && list.some(i => i.severity === "critical"));
  const bell = document.getElementById("bell"), n = list.reduce((x, i) => x + pending(i).length, 0);
  if (bell) { bell.hidden = !n; bell.textContent = `${n} waiting for you`; }
}
const announced = new Set();
function closePopup() { if (popup) popup.box.close(); }
function postpone() { if (live) for (const i of waiting()) for (const a of pending(i)) later.set(a.id, Date.now() + REMIND); closePopup(); alarm(false); }
function showPopup(i, list = waiting()) {
  if (!popup) {
    const box = h("dialog", {oncancel: e => { e.preventDefault(); postpone(); }, onclose: () => { box.remove(); popup = null; alarm(false); }});
    popup = {box}; document.body.append(box); box.showModal();
  }
  popup.id = i.incident_id; popup.last = ""; fillPopup(i, list); popup.box.scrollTop = 0;
}
function fillPopup(i, list) {
  const acts = pending(i), others = list.filter(x => x !== i), key = JSON.stringify([i.version, i.severity, acts.map(a => [a.id, a.blast]), others.map(x => [x.incident_id, x.title, x.severity, pending(x).length]), quiet]);
  if (popup.last === key) return;
  popup.last = key; popup.box.className = i.severity;
  popup.box.setAttribute("aria-label", "Decision needed: " + i.title);
  popup.box.replaceChildren(h("div", {className: "alarm"}, h("span", {}, i.severity === "critical" ? "CRITICAL: ACT NOW" : "DECISION NEEDED"), h("span", {}, others.length ? `${others.length} more waiting` : "Detected " + time(i.detected_at))),
    h("div", {className: "dbody"}, h("h1", {}, i.title), h("p", {className: "soft"}, `Target: ${i.target_asset}, tier ${i.criticality_tier} of 4 (1 is most critical). Detected ${time(i.detected_at)}.`),
      h("ul", {}, (i.detections || []).filter((d, n, all) => all.findLastIndex(x => x.technique === d.technique) === n).map(d => h("li", {}, h("b", {}, d.title + ". "), d.reason))),
      acts.map(a => h("div", {className: "ask"}, h("h2", {}, `${VERB[a.action]} ${a.target}?`), h("p", {className: "small"}, "Why you must decide: " + a.reasons.join(" ")),
        h("p", {className: "small"}, a.blast?.length ? "Would also cut off: " + a.blast.join(", ") : a.action === "block_ip" ? "No other user signed in from this address in the last hour." : "No other user is affected, as far as the logs show."),
        h("div", {className: "row"}, h("button", {className: "yes", onclick: decide(a, "approve")}, "Approve"), h("button", {className: "no", onclick: decide(a, "reject")}, "Reject")))),
      others.length ? h("div", {className: "next"}, h("h3", {}, "Also waiting"), others.map(x => h("button", {onclick: () => showPopup(x)}, Sev(x.severity), " ", x.title, h("span", {className: "soft small"}, " " + x.target_asset)))) : null,
      h("div", {className: "row foot"}, h("button", {onclick: () => { postpone(); i.incident_id ? go("room", i.incident_id) : go("response"); }}, "See all evidence"), h("button", {onclick: postpone}, "Remind me in 30 seconds"),
        i.severity === "critical" && !quiet ? h("button", {onclick: () => { quiet = true; alarm(false); fillPopup(i, waiting()); }}, "Silence the siren") : null)));
}
const decide = (a, choice) => press(async () => { const r = await api(`actions/${a.id}/${choice}`, {}); play(choice === "reject" ? "reject" : "approve"); return r; }, r => choice === "reject" ? "Rejected. Nothing was changed." : r.retest?.stopped ? `Done: ${VERB[a.action].toLowerCase()} ${a.target}. Re-test passed.` : "Carried out, but the re-test did not pass.");

/* ---------- control room ---------- */
const HEAD = {1: "Act now: a critical attack needs your decision", 2: "High alert: an attack needs your decision", 3: "Raised: check the open incidents", 4: "Guarded: all attacks so far are handled", 5: "All clear"};
function Threat() {
  const L = live.level, wait = live.incidents.filter(i => i.status === "pending_approval").length, done = live.incidents.filter(i => i.residual_status === "mitigated");
  const t = done.map(i => gap(i.detected_at, i.contained_at)).filter(x => x !== null).sort((a, b) => a - b);
  const N = (v, l) => h("div", {}, h("strong", {}, v), h("span", {className: "soft small"}, l));
  return h("div", {className: "card threat"}, h("div", {}, h("div", {className: "soft small"}, "Threat level (1 is worst)"), h("div", {className: "level", role: "img", "aria-label": "Threat level " + L}, [5, 4, 3, 2, 1].map(n => h("span", {className: n === L ? "on" : ""}, n)))),
    h("div", {}, h("div", {className: "big"}, HEAD[L]), h("div", {className: "soft", id: "conn"}, wait ? `${wait} incident${wait > 1 ? "s" : ""} waiting for you` : live.numbers.recent ? "Logs are arriving" : "No logs in the last 10 seconds")),
    h("div", {className: "nums"}, N(live.numbers.logs.toLocaleString(), "logs"), N(live.incidents.length, "incidents"), N(done.length, "contained"), N(secs(t[Math.floor(t.length / 2)]), "typical time to contain")));
}
function layout() {
  const zone = a => /router|firewall|gateway|forti|cisco/i.test(a.kind + a.hostname) ? 1 : /workstation|share|chat|laptop/i.test(a.kind) ? 3 : 2, cols = {1: [], 2: [], 3: []};
  assets.forEach(a => cols[zone(a)].push(a));
  const pos = {}, half = Math.ceil(cols[2].length / 2), rows = Math.max(cols[1].length, half, cols[3].length, 6), H = 70 + rows * 40;
  const put = (list, x) => list.forEach((a, n) => { pos[a.asset_id] = {x, y: 52 + n * ((H - 60) / list.length), a}; });
  put(cols[1], 215); put(cols[2].slice(0, half), 410); put(cols[2].slice(half), 575); put(cols[3], 770);
  return {pos, H};
}
function Map_() {
  const {pos, H} = layout(), W = 968, find = v => Object.values(pos).find(p => [p.a.asset_id, p.a.hostname, p.a.ip_or_url].some(k => k.toLowerCase() === String(v).toLowerCase()));
  const state = {}, links = [], outside = {}, worst = {hot: 3, wait: 2, safe: 1};
  const mark = (id, v) => { if (!state[id] || worst[v] > worst[state[id]]) state[id] = v; };
  for (const i of [...live.incidents].reverse()) {
    if (i.status === "closed") continue;
    const st = i.residual_status === "mitigated" ? "safe" : i.status === "pending_approval" ? (i.severity === "critical" ? "hot" : "wait") : "hot";
    const targets = [...new Set([...i.hosts, i.target_asset].map(find).filter(Boolean))], from = i.src_ips.map(ip => find(ip) || (outside[ip] = outside[ip] || {ip}));
    targets.forEach(t => mark(t.a.asset_id, st)); from.forEach(f => f.a ? mark(f.a.asset_id, st) : (f.st = st));
    from.forEach(f => (targets.length ? targets : []).forEach(t => t !== f && links.push([f, t, st, i])));
    if (from[0] && targets.length <= 1 && (targets[0] === from[0] || !targets.length) && i.techniques.includes("T1071.004")) { const out = outside["data leaving"] = outside["data leaving"] || {ip: "data leaving"}; out.st = st; links.push([from[0], out, st, i]); }
  }
  const out = Object.values(outside).slice(-8); out.forEach((o, n) => { o.x = 10; o.y = 52 + n * Math.min(56, (H - 70) / out.length); });
  const mid = p => p.y + 14, right = p => p.x + (p.a ? 145 : 135);
  return s("svg", {viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": "Network map. Attacks are also listed in the incident table below."},
    [["Internet", 10], ["Network edge", 215], ["Servers", 410], ["Workstations", 770]].map(([t, x]) => s("text", {class: "zone", x, y: 26}, t)),
    [195, 385, 745].map(x => s("line", {x1: x, x2: x, y1: 10, y2: H - 8, stroke: "#23303b", "stroke-dasharray": "3 6"})),
    links.filter(([f, t]) => f.x !== undefined && t.x !== undefined).map(([f, t, st, i]) => { const [l, r] = f.x <= t.x ? [f, t] : [t, f], same = l.x === r.x, x1 = right(l), x2 = same ? right(r) : r.x, bend = same ? 45 : (x2 - x1) / 2;
      const d = f.x <= t.x ? `M${x1},${mid(l)} C${x1 + bend},${mid(l)} ${same ? x2 + bend : x2 - bend},${mid(r)} ${x2},${mid(r)}` : `M${x2},${mid(r)} C${x2 - bend},${mid(r)} ${x1 + bend},${mid(l)} ${x1},${mid(l)}`;
      return s("path", {class: "link " + st, d}, s("title", {}, i.title)); }),
    Object.values(pos).map(p => Node_(p.x, p.y, 145, p.a.hostname, state[p.a.asset_id], `${p.a.hostname} (${p.a.kind}), tier ${p.a.criticality_tier}`)),
    out.map(o => Node_(o.x, o.y, 135, o.ip, o.st, o.ip === "data leaving" ? "Stolen data was leaving here" : "Attacker address " + o.ip)));
}
const Node_ = (x, y, w, name, st, title) => s("g", {class: "node " + (st || "")}, s("title", {}, title), s("rect", {class: "halo", x, y, width: w, height: 28, rx: 4}), s("rect", {class: "box", x, y, width: w, height: 28, rx: 4}),
  s("text", {x: x + 8, y: y + 18}, (st === "safe" ? "✓ " : st ? "! " : "") + (name.length > 17 ? name.slice(0, 16) + "…" : name)));
function Decisions() {
  const list = live.incidents.filter(i => pending(i).length).sort((a, b) => rank(b) - rank(a));
  return h("div", {className: "card"}, h("h2", {}, "Needs your decision"), list.length ? list.map(i => h("div", {className: "decide " + i.severity}, h("div", {className: "row"}, Sev(i.severity), h("b", {}, i.title)), h("p", {className: "small soft"}, i.target_asset + ", detected " + time(i.detected_at)),
    pending(i).map(a => h("div", {}, h("p", {}, `${VERB[a.action]} ${a.target}?`), h("div", {className: "row"}, h("button", {className: "yes", onclick: decide(a, "approve")}, "Approve"), h("button", {className: "no", onclick: decide(a, "reject")}, "Reject"), h("button", {onclick: () => go("room", i.incident_id)}, "Evidence"))))))
    : h("p", {className: "soft"}, "Nothing is waiting. The platform handles low-risk blocks by itself."));
}
function Incidents() {
  const open = i => () => go("room", i.incident_id);
  return h("div", {className: "card"}, h("h2", {}, "Incidents"), live.incidents.length ? Table(["Severity", "What happened", "Target", "Evidence", "Status", "Time"], live.incidents.map(i =>
    h("tr", {className: "go", tabIndex: 0, onclick: open(i), onkeydown: e => e.key === "Enter" && open(i)()}, [Sev(i.severity), [h("b", {}, i.title), h("div", {className: "soft small"}, i.techniques.join(", ") + (i.src_ips.length ? " from " + i.src_ips.join(", ") : ""))],
      `${i.target_asset} (tier ${i.criticality_tier})`, i.strength, Status(i.status), time(i.detected_at)].map(c => h("td", {}, c)))))
    : h("p", {className: "soft"}, "No incidents in this exercise. ", h("button", {onclick: () => go("mission")}, "Open the exercise page")));
}
function Feed() {
  const old = lastFeed; lastFeed = live.feed[0]?.id || 0;
  return h("div", {className: "card"}, h("h2", {}, "Logs arriving"), Rate(), h("div", {className: "feed"}, live.feed.map(e => h("div", {className: old && e.id > old ? "new" : "", title: `${e.source} ${nice(e.event_type)}`}, `${time(e.at)} ${e.source.padEnd(9)} ${nice(e.event_type)} ${e.user || ""} ${e.src_ip ? "from " + e.src_ip : ""} ${e.host_id ? "on " + e.host_id : ""}`))));
}
function Rate() {
  const n = Object.fromEntries(live.rate.map(r => [r.slot, r.n])), top = Math.max(...Object.values(n), 4);
  return s("svg", {viewBox: "0 0 336 46", width: "100%", role: "img", "aria-label": "Logs per 5 seconds, last 4 minutes"}, s("line", {x1: 0, x2: 336, y1: 45.5, y2: 45.5, stroke: "#474747"}),
    [...Array(48).keys()].map(i => { const v = n[i] || 0, H = 42 * v / top; return s("g", {}, s("title", {}, `${v} logs, ${i * 5} to ${i * 5 + 5} seconds ago`), s("rect", {x: 336 - (i + 1) * 7, y: 0, width: 7, height: 45, fill: "transparent"}), v ? s("rect", {x: 336 - (i + 1) * 7 + 1, y: 45 - H, width: 5, height: H, rx: 1.5, fill: "#338ced"}) : null); }));
}
/* Only a panel whose data changed is drawn again, so nothing flickers and buttons keep working. */
const panels = {};
function put(id, data, build) { const box = document.getElementById(id), key = JSON.stringify(data); if (box && (panels[id] !== key || !box.firstChild)) { if (box.contains(document.activeElement) && document.activeElement.tagName === "BUTTON" && busy) return; panels[id] = key; box.replaceChildren(build()); } }
function paint() {
  missionBar();
  if (page === "room" && !openId) {
    const inc = live.incidents.map(i => [i.incident_id, i.version, i.status, i.severity, i.strength, i.residual_status]), acts = live.actions.map(a => [a.id, a.status]);
    put("p-threat", [live.level, inc, live.numbers], Threat); put("p-map", [inc, assets.length], Map_); put("p-decide", [inc, acts], Decisions); put("p-inc", inc, Incidents); put("p-feed", [live.feed, live.rate], Feed);
  }
  if (page === "mission") put("p-steps", [live.mission, live.runs], MissionSteps);
}
function missionBar() {
  const box = document.getElementById("p-bar"); if (!box) return;
  const run = live.runs.find(r => r.state === "playing"), on = live.mission?.state === "playing";
  if (!run && !on) { box.replaceChildren(); return; }
  box.replaceChildren(h("div", {className: "mission"}, h("div", {className: "in"}, h("b", {}, on ? `Exercise, step ${live.mission.step + 1} of ${live.mission.steps.length}` : "Replaying"), h("span", {}, run ? run.title : "Next attack in a few seconds"),
    run ? h("progress", {max: run.total, value: run.sent + run.blocked, "aria-label": "Progress"}) : null, run?.blocked ? h("span", {}, `${run.blocked} attacker logs cut off by the block`) : null, on ? h("button", {onclick: press(() => api("mission/stop", {}), "Exercise stopped.")}, "Stop") : null)));
}

/* ---------- exercise page ---------- */
let scenarios = [];
const WATCH = {normal_day: "Nothing should happen. This proves the platform does not raise false alarms.", ssh_brute_force: "The attacker is blocked automatically within seconds, and the rest of the attack is cut off.",
  router_takeover: "Network attack. A router is a critical asset, so you must approve the block.", windows_domain: "Windows attack in three stages. To see all three stages, wait for the pop-up to say 3 stages before you approve.",
  linux_break_in: "Linux attack in two stages: the web account becomes a user, then reads the password file as root. Approve isolating the server."};
function MissionSteps() {
  const m = live.mission; if (!m) return h("p", {}, "The replay service is not running.");
  return h("ol", {className: "steps"}, m.steps.map((k, n) => { const sc = scenarios.find(x => x.key === k) || {}, run = live.runs.find(r => r.run_id === m.runs[n]), now = m.state === "playing" && n === m.step;
    return h("li", {className: now ? "now" : run && run.state === "finished" ? "done" : ""}, h("div", {}, h("h3", {}, sc.title || k), h("p", {className: "soft"}, sc.about), h("p", {className: "small"}, WATCH[k])), h("div", {className: "small"}, run ? `${run.sent} sent, ${run.blocked} cut off` : "Not played")); }));
}
const pages = {
  async room() {
    if (openId) return incident(openId);
    return [h("h1", {hidden: true}, "Control room"), h("div", {id: "p-threat"}), h("div", {className: "room"}, h("div", {}, h("div", {className: "card"}, h("h2", {}, "Network map"), h("div", {id: "p-map"}),
      h("div", {className: "key small soft"}, h("span", {}, dot("--l1"), "! under attack"), h("span", {}, dot("--l3"), "! waiting for you"), h("span", {}, dot("--l5"), "✓ contained"))), h("div", {id: "p-inc"})), h("div", {}, h("div", {id: "p-decide"}), h("div", {id: "p-feed"})))];
  },
  async mission() {
    scenarios = (await api("replay")).scenarios;
    return [h("h1", {}, "Exercise"), h("div", {className: "card"}, h("h2", {}, "Guided demo, about 3 minutes"), h("p", {}, "Plays five recordings in order: normal traffic first, one attack that is blocked automatically, then three multi-stage attacks: network, Windows and Linux. Pop-ups ask for your decision, and none is lost if you are slow."),
      h("div", {className: "row"}, h("button", {className: "main huge", onclick: async e => { const b = e.currentTarget; b.disabled = true; try { await fresh(); await api("mission/start", {}); play("start"); say("Exercise started. Monitoring is active."); go("room"); } catch (err) { toast(err.message, "bad"); b.disabled = false; } }}, "Start the demo"),
        h("button", {onclick: press(async () => { await fresh(); }, "Ready. All blocks are undone and old incidents are archived.")}, "Clear the screen")),
      h("p", {className: "small soft"}, "Starting clears the screen first: it undoes all blocks and archives old incidents. The audit log keeps everything."), h("div", {id: "p-steps"})),
      h("h2", {}, "Play one recording"), h("div", {className: "grid3"}, scenarios.map(x => h("div", {className: "card"}, h("h3", {}, x.title), h("p", {}, x.about), h("p", {className: "small soft"}, `${x.events} logs. ${x.origin}`), h("button", {onclick: press(() => api("replay/" + x.key, {}), "Playing. Watch the control room.")}, "Play")))),
      h("p", {className: "small soft"}, "These are recorded logs from public datasets. Only their times and speed are changed.")];
  },
  async events() {
    const rows = await api("events?search=" + encodeURIComponent(search)), box = h("input", {placeholder: "Search logs", value: search, "aria-label": "Search logs"});
    return [h("h1", {}, "Logs"), h("form", {className: "row", onsubmit: e => { e.preventDefault(); search = box.value; draw(); }}, box, h("button", {}, "Search")), h("p", {}),
      h("div", {className: "card"}, Table(["Time", "Source", "Type", "From", "Host", "User", "Original log"], rows.map(r => Row([time(r.timestamp_utc), r.source, nice(r.event_type), r.src_ip || "–", r.host_id || "–", r.user || "–", h("span", {className: "small soft"}, r.raw_log.slice(0, 160))]))))];
  },
  async response() {
    const [rows, d] = await Promise.all([api("manual"), api("replay")]);
    const kind = h("select", {"aria-label": "Action"}, ["block_ip", "disable_user", "isolate_host"].map(v => h("option", {value: v}, VERB[v]))), target = h("input", {placeholder: "Address, user or machine", "aria-label": "Target"});
    return [h("h1", {}, "Response"), h("div", {className: "two"}, h("div", {}, h("div", {className: "card"}, h("h2", {}, "Request an action"), h("p", {}, "Protected systems, such as the domain controller DC01, are always refused."),
      h("div", {className: "row"}, kind, target, h("button", {className: "main", onclick: press(() => api("manual", {action: kind.value, target: target.value.trim()}), r => r.status === "refused" ? "Refused: protected system." : "Requested. Approve it below.")}, "Request"))), rows.map(Action)),
      h("div", {className: "card"}, h("h2", {}, "Active rules"), h("p", {className: "small soft"}, "These devices are simulated."), Table(["Device", "Rules"], Object.entries(d.devices).map(([k, v]) => Row([k, v.join(", ") || "none"])))))];
  },
  async models() {
    const m = await api("models"), pct = x => (100 * x).toFixed(1) + "%";
    const Matrix = r => Table(["", "Alert raised", "No alert"], [Row(["Attack", `${r.tp.toLocaleString()} caught`, `${r.fn.toLocaleString()} missed`]), Row(["Normal", `${r.fp.toLocaleString()} false alarms`, `${r.tn.toLocaleString()} correct`])]);
    return [h("h1", {}, "How well detection works"), h("p", {className: "soft"}, "All numbers come from public datasets, on rows the tested model did not see in training. No attack was written by hand. Made " + m.made_at + "."),
      m.coverage ? h("div", {className: "card"}, h("h2", {}, "Attack recordings"), h("p", {}, "Each recording was played through the whole engine. The rules for these attacks were written with the recordings available, so this shows coverage, not accuracy on unknown attacks."), Table(["Recording", "Expected", "Found", "Result"], m.coverage.map(c => Row([c.title, c.expected.join(", ") || "no alert", c.found.join(", ") || "no alert", c.ok ? Tag("as expected", "good") : Tag("different", "bad")])))) : null,
      h("div", {className: "two"}, m.tests.map(t => h("div", {className: "card"}, h("h2", {}, t.title), h("p", {}, t.about), Matrix(t), h("p", {className: "small soft"}, `Accuracy ${pct(t.accuracy)}, precision ${pct(t.precision)}, recall ${pct(t.recall)}, F1 ${pct(t.f1)}, false alarm rate ${(100 * t.false_alarm_rate).toFixed(2)}%`), t.limits ? h("p", {className: "small"}, "Limit: " + t.limits) : null))),
      h("div", {className: "card"}, h("h2", {}, "Choosing the login threshold"), Table(["Threshold", "Attacks caught", "Missed", "False alarms"], m.thresholds.map(t => Row([t.threshold, t.tp, t.fn, t.fp])))),
      h("div", {className: "two"},
        h("div", {className: "card"}, h("h2", {}, "DNS theft tools the model never saw"), h("p", {}, "Each tool was hidden from training, then used as the exam."),
          Table(["Tool", "Caught"], m.tests.filter(t => t.by_tool).flatMap(t => Object.entries(t.by_tool).map(([k, v]) => Row([k, pct(v.caught / v.of)]))))),
        m.honeynet ? h("div", {className: "card"}, h("h2", {}, "Real attackers on decoy servers"), h("p", {}, "SSH attackers from the internet, by how many guesses they made in a day."),
          Table(["Guesses", "Limit of 20 a day", "Limit of 8 a day"], Object.keys(m.honeynet["8"].attackers).map(k => Row([k, ...["20", "8"].map(l => { const v = m.honeynet[l].attackers[k]; return `${v.caught} of ${v.of}`; })]))),
          h("p", {className: "small soft"}, `With the limit of 8, ${m.honeynet["8"].false_alarms} of ${m.honeynet["8"].normal_days.toLocaleString()} normal user days would raise an alert for a person to check.`)) : null)];
  },
  async admin() {
    const [d, up] = await Promise.all([api("admin"), api("services")]);
    return [h("h1", {}, "Admin"), h("div", {className: "card"}, h("h2", {}, "Services"), Object.entries(up).map(([k, v]) => Tag(`${k}: ${v ? "running" : "not responding"}`, v ? "good" : "bad"))),
      h("div", {className: "card nums"}, [[d.audit_check.valid ? "Intact" : "Changed at row " + d.audit_check.broken_at, "audit log"], [d.llm.calls, "AI calls today"], [`${(+d.llm.tokens).toLocaleString()} of ${d.llm.budget.toLocaleString()}`, "AI tokens today"], ["$0", "AI cost (runs locally)"], [secs(d.llm.avg_seconds), "average AI time"], [d.llm.fallbacks, "AI answers replaced by the template"]].map(([v, l]) => h("div", {}, h("strong", {}, v), h("span", {className: "soft small"}, l)))),
      h("div", {className: "card"}, h("h2", {}, "Audit log"), Table(["Time", "Who", "What", "Details"], d.audit.map(a => Row([time(a.at), a.actor, nice(a.action), h("span", {className: "small soft"}, a.detail.slice(0, 220))])))),
      h("div", {className: "card"}, h("h2", {}, "Assets from GRC"), Table(["Asset", "Host", "Address", "Tier", "Max downtime", "Owner", "Last refreshed"], d.assets.map(a => Row([a.asset_id, a.hostname, a.ip_or_url, a.criticality_tier, a.mtd_minutes + " min", a.owner, time(a.refreshed_at)])))),
      h("div", {className: "card"}, h("h2", {}, "Red Team findings"), d.findings.length ? Table(["Finding", "Target", "Received", "Incident"], d.findings.map(f => Row([f.finding_id, f.target_asset, time(f.received_at), f.incident_id || "–"]))) : h("p", {className: "soft"}, "None received.")),
      h("div", {className: "card"}, h("h2", {}, "Logs that could not be read"), d.unreadable.length ? Table(["Time", "Source", "Problem", "Log"], d.unreadable.map(a => Row([time(a.at), a.source, a.error, a.raw]))) : h("p", {className: "soft"}, "None."))];
  }
};
const dot = v => { const i = h("i"); i.style.background = `var(${v})`; return i; };
async function fresh() { await api("mission/new", {}); later.clear(); seenActions = null; lastLevel = null; closePopup(); }

/* ---------- one incident ---------- */
function Bars(x) {
  const max = Math.max(...x.contributions.map(c => Math.abs(c.shap)), 0.01), sw = c => { const i = h("i", {className: c}); return i; };
  return [h("p", {className: "small soft key"}, "What pushed the score:", h("span", {}, sw("up"), "towards attack"), h("span", {}, sw("down"), "towards normal")),
    h("div", {className: "bars"}, x.contributions.map(c => { const bar = h("i", {className: c.shap >= 0 ? "up" : "down", title: `${c.feature}: ${c.shap}`}), w = 50 * Math.abs(c.shap) / max;
      bar.style.width = w + "%"; bar.style.left = (c.shap >= 0 ? 50 : 50 - w) + "%"; return [h("span", {}, `${c.feature} = ${c.value}`), h("div", {className: "track"}, bar), h("span", {className: "small"}, (c.shap > 0 ? "+" : "") + c.shap.toFixed(2))]; }))];
}
function Action(a) {
  const on = ["executed", "partial"].includes(a.status), kind = a.status === "executed" ? "good" : a.status === "pending_approval" ? "wait" : ["refused", "failed"].includes(a.status) ? "bad" : "";
  return h("div", {className: "card"}, h("h3", {}, `${VERB[a.action]} ${a.target}`), h("p", {}, Tag({pending_approval: "waiting for you", executed: "done", rolled_back: "undone"}[a.status] || a.status, kind), a.decided_by ? h("span", {className: "soft small"}, "by " + a.decided_by) : null),
    (a.reasons || []).map(r => h("p", {className: "small"}, r)), a.blast?.length ? h("p", {className: "small"}, "People who would lose access: " + a.blast.join(", ")) : null,
    a.results ? h("p", {className: "small"}, a.results.map(r => Tag(`${r.vendor} ${r.ok ? "ok" : "failed"}`, r.ok ? "" : "bad"))) : null, a.retest ? h("p", {className: "small"}, h("b", {}, a.retest.stopped ? "Re-test passed. " : "Re-test failed. "), a.retest.detail) : null,
    on && a.expires_at && a.action === "block_ip" ? h("p", {className: "small soft"}, "Removed automatically at " + time(a.expires_at)) : null,
    h("div", {className: "row"}, a.status === "pending_approval" ? [h("button", {className: "yes", onclick: decide(a, "approve")}, "Approve"), h("button", {className: "no", onclick: decide(a, "reject")}, "Reject")] : null, on ? h("button", {onclick: press(() => api(`actions/${a.id}/rollback`, {}), "Undone.")}, "Undo") : null));
}
async function incident(id) {
  const d = await api("incidents/" + id), i = d.incident, b = i.brief, a = d.asset, steps = d.detections.filter((x, n, all) => all.findIndex(y => y.technique === x.technique) === n);
  return [h("p", {}, h("button", {onclick: () => go("room")}, "Back to the control room")), h("h1", {}, i.title), h("p", {}, Sev(i.severity), " ", Tag(i.strength + " evidence"), Status(i.status), h("span", {className: "soft small"}, i.incident_id)),
    h("ol", {className: "chain"}, steps.map(x => h("li", {}, h("b", {}, x.title), h("div", {className: "small soft"}, `${x.technique}, ${time(x.detected_at)}`))), h("li", {className: i.contained_at ? "end" : "pause"}, h("b", {}, i.contained_at ? "Contained" : "Not contained yet"), h("div", {className: "small soft"}, i.contained_at ? `${secs(gap(i.detected_at, i.contained_at))} after detection` : "Needs a decision or more evidence"))),
    h("div", {className: "two"}, h("div", {}, h("div", {className: "card"}, h("h2", {}, "Summary"), b ? [h("p", {}, b.summary), h("p", {}, b.impact), h("ol", {}, b.next_steps.map(x => h("li", {}, x))), h("p", {className: "small soft"}, `Text written by ${b.written_by}; it can be wrong and it cannot approve anything. The numbered steps come from a fixed playbook, not from the AI.`),
        h("p", {className: "small"}, "MITRE notes used: ", b.sources.map(x => [h("a", {href: x.url, target: "_blank", rel: "noreferrer"}, `${x.id} ${x.name}`), "  "]))] : h("p", {className: "soft"}, "The local AI is writing a summary. Reopen this page in a few seconds.")),
      d.detections.map(x => { const e = x.explanation; return h("div", {className: "card"}, h("h2", {}, `${x.title} (${x.technique})`), h("p", {}, e.reason), h("p", {}, Object.entries(x.votes || {}).map(([k, v]) => Tag(`${k}: ${v ? "alert" : "no alert"}`))), e.contributions.length ? Bars(e) : null,
        x.confidence !== null ? h("p", {className: "small"}, `Model score: ${(100 * x.confidence).toFixed(0)} out of 100. The score is not evidence by itself.`) : null, e.would_change ? h("p", {className: "small"}, e.would_change) : null, h("details", {open: true}, h("summary", {}, "Original logs"), h("pre", {}, e.evidence.join("\n\n")))); })),
    h("div", {}, h("h2", {}, "Response"), d.actions.length ? d.actions.map(Action) : h("p", {className: "soft"}, "No action proposed."),
      h("div", {className: "card"}, h("h2", {}, "Asset"), a ? Table([], [["Name", a.hostname], ["Tier", a.criticality_tier + " (1 is most critical)"], ["Owner", a.owner], ["Max downtime", a.mtd_minutes + " min"], ["Standards", a.applicable_standards.join(", ")]].map(Row)) : h("p", {className: "soft"}, "Not in the GRC list, so it is treated as tier 2."))))];
}

/* ---------- frame ---------- */
function loginPage() {
  const name = h("input", {placeholder: "Name", "aria-label": "Name", autocomplete: "username"}), pass = h("input", {type: "password", placeholder: "Password", "aria-label": "Password", autocomplete: "current-password"});
  return h("form", {className: "card login", onsubmit: async e => { e.preventDefault(); try { await api("login", {name: name.value, password: pass.value}); await enter(); } catch (err) { toast(err.message, "bad"); } }}, h("h1", {}, "Blue Team Control Room"), name, pass, h("button", {className: "main"}, "Sign in"));
}
async function enter() { me = await api("me"); assets = await api("assets"); live = await api("live"); await draw(); poll(); }
function go(p, id = null) { page = p; openId = id; draw(); scrollTo(0, 0); }
async function draw() {
  const mine = ++turn;
  if (!me) { document.body.className = ""; closePopup(); alarm(false); app.replaceChildren(loginPage()); return; }
  let body; try { body = await pages[page](); } catch (err) { body = [h("div", {className: "card"}, err.message)]; }
  if (mine !== turn || !me) return;
  for (const k in panels) delete panels[k];
  const names = {room: "Control room", mission: "Exercise", response: "Response", events: "Logs", models: "Model results", ...(me.name === "admin" ? {admin: "Admin"} : {})};
  app.replaceChildren(h("header", {}, h("div", {className: "in"}, h("b", {}, "Blue Team"), h("nav", {}, Object.entries(names).map(([k, v]) => h("button", {className: page === k ? "on" : "", onclick: () => go(k)}, v))),
    h("span", {className: "end"}, h("button", {id: "bell", className: "bell", hidden: true, onclick: () => { later.clear(); queue(); }}), Switch("Sound", "sound", () => sound, v => { sound = v; if (!v) alarm(false); }), Switch("Voice", "voice", () => voice, v => { voice = v; }), me.name, h("button", {onclick: async () => { await api("logout", {}); me = null; draw(); }}, "Sign out"))), h("div", {id: "p-bar"})),
    h("main", {}, ...body.flat(9).filter(Boolean)));
  if (live) { paint(); if (!busy) queue(); }
}
enter().catch(() => { me = null; draw(); });
