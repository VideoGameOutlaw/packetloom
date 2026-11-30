"use strict";
const $ = (id) => document.getElementById(id);
const C = ["#1d5c43", "#b0561b", "#8d7a5a", "#37506e"];
const INK = "#3b2a1a", SEPIA = "#75583a", RULE = "#d8c8a2", RED = "#8f2d1c";
const FATES = ["Delivered", "Dropped by the queue", "Lost on the link", "Link is down", "Delivered corrupt", "Duplicate"];
let sc, run, rec, t = 0, span = 1, sel = -1, field = null, playing = false, hits = [], token = 0;

async function inflate(b64) {
  const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const s = new Blob([raw]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(s).arrayBuffer());
}
async function load(r) {
  if (r.rec) return r.rec;
  const b = await inflate(r.data), n = r.count, dv = new DataView(b.buffer);
  const o = { n, sent: new Float64Array(n), out: new Float64Array(n), arr: new Float64Array(n), from: b.subarray(12 * n, 13 * n), to: b.subarray(13 * n, 14 * n), fate: b.subarray(14 * n, 15 * n), flow: b.subarray(15 * n, 16 * n), len: new Uint16Array(n), at: new Uint32Array(n + 1), b };
  let p = 0, h = 19 * n, slow = 0;
  for (let i = 0; i < n; i++) {
    p = (p + dv.getUint32(4 * i, true)) >>> 0;
    o.sent[i] = p / 1e6;
    o.out[i] = o.sent[i] + dv.getUint32(4 * (n + i), true) / 1e6;
    o.arr[i] = o.out[i] + dv.getUint32(4 * (2 * n + i), true) / 1e6;
    o.len[i] = dv.getUint16(16 * n + 2 * i, true);
    o.at[i] = h;
    h += b[18 * n + i];
    slow = Math.max(slow, o.arr[i] - o.sent[i]);
  }
  o.at[n] = h;
  o.slow = slow;
  r.data = null;
  return (r.rec = o);
}
const head = (i) => rec.b.subarray(rec.at[i], rec.at[i + 1]);

// first index sent at or after x
function lower(x) {
  let lo = 0, hi = rec.n;
  while (lo < hi) { const m = (lo + hi) >> 1; if (rec.sent[m] < x) lo = m + 1; else hi = m; }
  return lo;
}
function ctx(cv) {
  const r = cv.getBoundingClientRect(), d = Math.min(devicePixelRatio || 1, 2);
  if (cv.width !== Math.round(r.width * d) || cv.height !== Math.round(r.height * d)) { cv.width = Math.round(r.width * d); cv.height = Math.round(r.height * d); }
  const g = cv.getContext("2d");
  g.setTransform(d, 0, 0, d, 0, 0);
  g.clearRect(0, 0, r.width, r.height);
  return [g, r.width, r.height];
}
function ticks(lo, hi, n) {
  const raw = (hi - lo) / n, p = 10 ** Math.floor(Math.log10(raw)), s = [1, 2, 5, 10].find((m) => m * p >= raw) * p, v = [];
  for (let x = Math.ceil(lo / s - 1e-9) * s; x <= hi + 1e-9; x += s) v.push(x);
  return [v, s];
}
const fmtT = (x, s) => (s < 1 ? x.toFixed(Math.max(0, Math.ceil(-Math.log10(s) - 1e-9))) : String(Math.round(x)));
const F = '13px "Iowan Old Style",Palatino,Georgia,serif', FT = '12px "American Typewriter","Courier New",monospace';

function geometry(W, H) {
  const left = W < 520 ? 58 : 84, top = 24, bot = H - 30, n = run.lanes.length;
  return { left, right: W - 16, y: (l) => top + ((bot - top) * l) / (n - 1), bot, t0: t - span / 2, x: (s) => left + ((s - (t - span / 2)) / span) * (W - 16 - left) };
}
function drawLoom() {
  const [g, W, H] = ctx($("loom")), G = geometry(W, H), t1 = G.t0 + span;
  hits = [];
  g.font = FT;
  const [tv, ts] = ticks(G.t0, t1, W < 520 ? 4 : 8);
  g.textAlign = "center";
  for (const x of tv) {
    g.strokeStyle = RULE; g.lineWidth = 1; g.globalAlpha = 0.7;
    g.beginPath(); g.moveTo(G.x(x), 10); g.lineTo(G.x(x), G.bot + 6); g.stroke();
    g.globalAlpha = 1; g.fillStyle = SEPIA;
    if (x >= 0) g.fillText(fmtT(x, ts) + " s", G.x(x), H - 8);
  }
  g.save();
  g.beginPath(); g.rect(G.left, 4, G.right - G.left, G.bot + 16); g.clip();
  const list = [];
  for (let i = lower(G.t0 - rec.slow - 0.001); i < rec.n && rec.sent[i] <= t1; i++) if (rec.arr[i] >= G.t0) list.push(i);
  const dense = list.length > 500 ? 0.55 : 1;
  for (const i of list) {
    const a = G.y(rec.from[i]), b = G.y(rec.to[i]), x0 = G.x(rec.sent[i]), x1 = G.x(rec.out[i]), x2 = G.x(rec.arr[i]);
    const f = rec.fate[i] & 127, big = rec.len[i] > 300, col = C[rec.flow[i]], lost = f === 1 || f === 2 || f === 3;
    const dir = Math.sign(b - a), off = dir * 5, A = a + off;
    let B = b - off, X = x2;
    if (lost) { B = A + (b - a) * (f === 1 ? 0.1 : 0.4); X = x1 + (f === 1 ? 0 : 5); }
    g.strokeStyle = col; g.globalAlpha = (i === sel ? 1 : dense * (big ? 0.95 : 0.6)); g.lineWidth = i === sel ? 4 : big ? 2 : 1.1;
    if (x1 - x0 > 1.5 && !lost) { // waiting and serialising at the sender
      g.save(); g.globalAlpha *= 0.4; g.lineWidth = i === sel ? 3 : 1; g.beginPath(); g.moveTo(x0, A); g.lineTo(x1, A); g.stroke(); g.restore();
    }
    g.beginPath(); g.moveTo(lost && f === 1 ? x0 : x1, A); g.lineTo(X, B); g.stroke();
    if (lost || f === 4) {
      g.globalAlpha = 1; g.strokeStyle = RED; g.lineWidth = 1.8;
      g.beginPath(); g.moveTo(X - 3.5, B - 3.5); g.lineTo(X + 3.5, B + 3.5); g.moveTo(X + 3.5, B - 3.5); g.lineTo(X - 3.5, B + 3.5); g.stroke();
    } else if (span < run.span * 1.5 && dense === 1) {
      const an = Math.atan2(B - A, X - x1);
      g.fillStyle = col; g.beginPath(); g.moveTo(X, B); g.lineTo(X - 6 * Math.cos(an - 0.38), B - 6 * Math.sin(an - 0.38)); g.lineTo(X - 6 * Math.cos(an + 0.38), B - 6 * Math.sin(an + 0.38)); g.fill();
    }
    if (rec.fate[i] & 128) { g.globalAlpha = 1; g.fillStyle = "#a87b24"; g.beginPath(); g.arc((x1 + X) / 2, (A + B) / 2, 3, 0, 7); g.fill(); }
    hits.push([i, lost && f === 1 ? x0 : x1, A, X, B]);
  }
  g.globalAlpha = 1;
  g.restore();
  run.lanes.forEach((name, l) => {
    const y = G.y(l);
    g.strokeStyle = INK; g.lineWidth = 1.6; g.beginPath(); g.moveTo(G.left, y); g.lineTo(G.right, y); g.stroke();
    g.fillStyle = INK; g.font = F; g.textAlign = "right"; g.fillText(name, G.left - 10, y + 4);
  });
  g.strokeStyle = INK; g.setLineDash([2, 3]); g.lineWidth = 1; g.beginPath(); g.moveTo(G.x(t), 6); g.lineTo(G.x(t), G.bot + 8); g.stroke(); g.setLineDash([]);
}
function chartGeom(W) { return { left: W < 520 ? 48 : 84, right: W - 16 }; }
function drawCharts() {
  const [g, W, H] = ctx($("charts")), { left, right } = chartGeom(W), D = run.duration, X = (s) => left + (s / D) * (right - left);
  const n = run.panels.length, h = (H - 22) / n;
  g.fillStyle = "rgba(168,123,36,.2)";
  const bx = Math.max(left, X(t - span / 2)), bw = Math.max(3, Math.min(right, X(t + span / 2)) - bx);
  g.fillRect(bx, 4, bw, H - 24);
  run.panels.forEach((p, k) => {
    const y0 = k * h + 20, y1 = (k + 1) * h - 5, ss = run.series.filter((s) => s.panel === k);
    let hi = 0;
    for (const s of ss) if (!s.dash) for (const v of s.v) hi = Math.max(hi, v);
    hi = hi * 1.12 || 1;
    const [yt] = ticks(0, hi, 3), Y = (v) => y1 - (Math.min(v, hi) / hi) * (y1 - y0);
    g.font = FT; g.textAlign = "right";
    for (const v of yt) {
      g.strokeStyle = v ? RULE : SEPIA; g.lineWidth = 1; g.beginPath(); g.moveTo(left, Math.round(Y(v)) + 0.5); g.lineTo(right, Math.round(Y(v)) + 0.5); g.stroke();
      g.fillStyle = SEPIA; g.fillText(v >= 1000 ? v / 1000 + "k" : String(+v.toFixed(2)), left - 7, Y(v) + 4);
    }
    g.font = F; g.textAlign = "left"; g.fillStyle = INK; g.fillText(p.title + ", " + p.unit, left, y0 - 7);
    const stop = left + g.measureText(p.title + ", " + p.unit).width + 34;
    let lx = right; g.textAlign = "right";
    const i = Math.min(Math.round(t / run.step), (ss[0] || { v: [0] }).v.length - 1);
    for (const s of ss.slice().reverse()) {
      const label = s.name + " " + (Math.abs(s.v[i]) >= 100 ? Math.round(s.v[i]) : +s.v[i].toFixed(1));
      if (lx - g.measureText(label).width > stop) {
        g.fillStyle = INK; g.fillText(label, lx, y0 - 7);
        lx -= g.measureText(label).width + 6;
        g.strokeStyle = C[s.color]; g.lineWidth = 2; g.setLineDash(s.dash ? [3, 2] : []); g.beginPath(); g.moveTo(lx - 14, y0 - 11); g.lineTo(lx, y0 - 11); g.stroke(); g.setLineDash([]);
        lx -= 26;
      }
    }
    for (const s of ss) {
      g.strokeStyle = C[s.color]; g.lineWidth = s.dash ? 1.1 : 1.8; g.setLineDash(s.dash ? [4, 3] : []);
      g.beginPath();
      let pen = false;
      s.v.forEach((v, j) => { if (v === 0 && !pen) return; const x = X(j * run.step), y = Y(v); if (pen) g.lineTo(x, y); else g.moveTo(x, y); pen = true; });
      g.stroke(); g.setLineDash([]);
    }
  });
  g.strokeStyle = INK; g.lineWidth = 1.2; g.beginPath(); g.moveTo(X(t), 4); g.lineTo(X(t), H - 20); g.stroke();
  const [tv, ts] = ticks(0, D, W < 520 ? 4 : 8);
  g.font = FT; g.fillStyle = SEPIA; g.textAlign = "center";
  for (const x of tv) g.fillText(fmtT(x, ts) + " s", X(x), H - 4);
}
let queued = false;
function draw() {
  if (queued) return;
  queued = true;
  requestAnimationFrame(() => {
    queued = false;
    if (!rec) return;
    drawLoom(); drawCharts();
    $("clock").textContent = t.toFixed(span < 0.1 ? 4 : 3) + " s";
    const c = $("charts");
    c.setAttribute("aria-valuemax", run.duration); c.setAttribute("aria-valuenow", t.toFixed(3));
  });
}
const num = (h) => parseInt(h, 16);
const ip4 = (h) => h.match(/../g).map(num).join(".");
const ip6 = (h) => h.match(/..../g).map((x) => num(x).toString(16)).join(":").replace(/(^|:)0(:0)+(:|$)/, "::");
const mac = (h) => h.match(/../g).join(":");
const PROTO = { 1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6" }, ETHER = { 0x800: "IPv4", 0x806: "ARP", 0x86dd: "IPv6" };
function value(f) {
  if (/MAC$/.test(f.name) || (f.layer === "Ethernet" && f.len === 48)) return mac(f.hex);
  if (f.len === 32 && /address|^source$|^destination$/.test(f.name)) return ip4(f.hex);
  if (f.len === 128) return ip6(f.hex);
  if (f.len <= 32) return String(num(f.hex));
  return "0x" + f.hex;
}
function meaning(f) {
  const v = f.len <= 32 ? num(f.hex) : 0, n = f.name;
  if (f.layer === "Ethernet" && n === "type") return (ETHER[v] || "Other") + " follows.";
  if (n === "protocol" || n === "next header") return (PROTO[v] || "Protocol " + v) + " follows.";
  if (n === "header length" || n === "data offset") return v + " words of 32 bits make " + v * 4 + " bytes of header.";
  if (n === "ECN") return ["Sender does not use ECN.", "ECN-capable, ECT(1).", "ECN-capable, ECT(0).", "Congestion experienced: a queue marked this packet."][v];
  if (n === "TTL" || n === "hop limit") return "Routers may forward it " + v + " more times.";
  if (n === "DF") return v ? "Routers must not fragment it. Path MTU discovery depends on this." : "Routers may fragment it.";
  if (n === "MF") return v ? "More fragments follow." : "The last or only fragment.";
  if (f.layer === "ICMP" && n === "type") return ({ 0: "Echo reply.", 3: "Destination unreachable.", 8: "Echo request.", 11: "Time exceeded." })[v] || "";
  if (f.layer === "ARP" && n === "operation") return v === 1 ? "Request: who has the target address?" : "Reply: the sender has it.";
  if (f.layer === "ICMP" && n === "sequence") return "Number of this ping.";
  const M = { sequence: "Number of the first byte carried.", acknowledgment: "Next byte the sender of this packet expects.", window: "Receive window before scaling.", SYN: "Synchronise: opens a connection.", FIN: "The sender has finished.", RST: "Abort the connection.", ACK: "The acknowledgment number is valid.", PSH: "Deliver to the application now.", ECE: "Echo of a congestion mark, or on a SYN a request to use ECN.", CWR: "The sender has reduced its window.", TSval: "The sender's clock in milliseconds, with a random offset.", TSecr: "The peer's clock as last heard.", "left edge": "Start of a range received out of order.", "right edge": "End of a range received out of order.", MSS: "Largest segment it will accept.", shift: "Windows will be shifted left by this many bits.", checksum: "One's complement sum of the packet and pseudo header.", "header checksum": "One's complement sum of the header only." };
  return M[n] || "";
}
function summary(fs, i) {
  const get = (l, n) => { const f = fs.find((x) => x.layer === l && x.name === n); return f && num(f.hex); };
  if (fs.some((f) => f.layer === "TCP")) {
    const fl = ["SYN", "FIN", "RST", "PSH", "ACK", "ECE", "CWR"].filter((n) => get("TCP", n));
    const n = rec.len[i] - 14 - get("IPv4", "header length") * 4 - get("TCP", "data offset") * 4;
    return [n > 0 ? "TCP data, " + n + " bytes" : "TCP " + fl.join(" "), "seq " + get("TCP", "sequence") + "\nack " + get("TCP", "acknowledgment")];
  }
  if (fs.some((f) => f.layer === "ICMP")) return ["ICMP echo " + (get("ICMP", "type") === 8 ? "request" : get("ICMP", "type") === 0 ? "reply" : ""), "sequence " + (get("ICMP", "sequence") ?? "")];
  if (fs.some((f) => f.layer === "UDP")) return ["UDP datagram", "port " + get("UDP", "source port") + " to " + get("UDP", "destination port")];
  if (fs.some((f) => f.layer === "ARP")) return [get("ARP", "operation") === 1 ? "ARP request" : "ARP reply", ""];
  return ["Ethernet frame", ""];
}
const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);
const SHORT = { "source port": "src port", "destination port": "dst port", "header checksum": "checksum", "fragment offset": "offset", "urgent pointer": "urgent", "header length": "IHL", "data offset": "off" };
function select(i, scroll) {
  sel = i;
  const el = $("form");
  if (i < 0) { el.innerHTML = '<h3>No packet chosen</h3><p class="empty">Click a thread on the loom to read it.</p>'; return; }
  const b = head(i), fs = dissect(b), [h, sub] = summary(fs, i), fate = rec.fate[i] & 127, bad = fate >= 1 && fate <= 4;
  let layers = "", cur = "", base = 0;
  fs.forEach((f, k) => {
    if (f.layer !== cur) { if (cur) layers += "</div></div>"; cur = f.layer; base = f.off; layers += '<div class="layer"><h4>' + f.layer + '</h4><div class="grid">'; }
    const parts = [];
    for (let o = f.off; o < f.off + f.len;) { // split at 32-bit rows
      const w = Math.min(f.off + f.len - o, 32 - ((o - base) % 32));
      parts.push(w);
      o += w;
    }
    const at = parts.indexOf(Math.max(...parts)), v = value(f);
    parts.forEach((w, pi) => {
      const wide = pi === at;
      const room = w * 0.95, label = SHORT[f.name] || f.name;
      let txt = "";
      if (wide) txt = (label + " " + v).length <= room * 0.98 ? label + " " + v : v.length <= room ? v : "";
      if (f.len === 1 && num(f.hex)) txt = "1"; else if (f.len === 1) txt = "0";
      layers += '<button data-k="' + k + '" style="grid-column:span ' + w + '" title="' + esc(f.name + " " + v) + '">' + esc(txt) + "</button>";
    });
  });
  layers += "</div></div>";
  const dir = run.lanes[rec.from[i]] + " to " + run.lanes[rec.to[i]], wait = (rec.out[i] - rec.sent[i]) * 1000;
  el.innerHTML = '<div class="mark' + (bad ? " bad" : "") + '"><span>No.</span><b>' + (i + 1) + "</b></div><h3>" + esc(h) + '</h3><p class="sub">' + esc(dir) + "<br>" + esc(sub).replace("\n", "<br>") + (sub ? "<br>" : "") + rec.len[i] + " bytes, sent " + rec.sent[i].toFixed(4) + " s<br>" + FATES[fate] + (fate === 0 ? ", " + wait.toFixed(1) + " ms in queue" : "") + (rec.fate[i] & 128 ? ", CE marked" : "") + '</p><div class="layers">' + layers + '</div><div class="field" id="field"></div>';
  el.querySelectorAll(".grid button").forEach((x) => { x.onclick = () => showField(fs, +x.dataset.k, b); x.onmouseenter = () => showField(fs, +x.dataset.k, b); });
  const want = field && fs.findIndex((f) => f.layer === field.layer && f.name === field.name);
  const k = want >= 0 && want !== null ? want : Math.max(0, fs.findIndex((f) => f.name === "sequence" || f.name === "operation"));
  showField(fs, k, b);
  const l = el.querySelector(".layers"), on = el.querySelector("button.on");
  if (on && scroll !== false) l.scrollTop = on.offsetTop - l.offsetTop - l.clientHeight / 2;
}
function nibbles(bits) {
  const out = [], r = bits.length % 4;
  if (r) out.push(bits.slice(0, r));
  for (let i = r; i < bits.length; i += 4) out.push(bits.slice(i, i + 4));
  return out;
}
function showField(fs, k, b) {
  const f = fs[k];
  field = f;
  document.querySelectorAll(".grid button").forEach((x) => x.classList.toggle("on", +x.dataset.k === k));
  const bits = bitsOf(b, f.off, Math.min(f.len, 128));
  $("field").innerHTML = "<strong>" + f.layer + " " + esc(f.name) + '</strong> <span class="val">' + esc(value(f)) + "</span><p>Byte " + (f.off >> 3) + ", bit " + (f.off & 7) + ", " + f.len + (f.len > 1 ? " bits. " : " bit. ") + meaning(f) + '</p><div class="bits">' + nibbles(bits).map((q) => "<span>" + [...q].map((x) => (x === "1" ? '<s class="one">1</s>' : "<s>0</s>")).join("") + "</span>").join("") + "</div>";
}
function seek(x) { t = Math.max(0, Math.min(run.duration, x)); draw(); }
function step(d) {
  let i = sel < 0 ? lower(t) - 1 : sel;
  i = Math.max(0, Math.min(rec.n - 1, i + d));
  select(i);
  const x = rec.out[i];
  if (x < t - span * 0.45 || x > t + span * 0.45) seek(x); else draw();
}
async function choose(s, r) {
  const mine = ++token;
  sc = s;
  const next = s.runs[r], got = await load(next);
  if (mine !== token) return;
  const keep = run && run !== next && s.runs.includes(run);
  if (!keep) { t = next.focus; span = next.span; }
  run = next; rec = got; sel = -1;
  $("title").textContent = s.title; $("text").textContent = s.text;
  $("facts").innerHTML = run.facts.map((f) => '<div class="fact"><b>' + esc(f.value) + "</b><span>" + esc(f.unit) + "</span><div>" + esc(f.label) + "</div></div>").join("");
  $("runs").innerHTML = s.runs.map((x, i) => '<button aria-pressed="' + (x === run) + '" data-i="' + i + '">' + esc(x.name) + "</button>").join("");
  $("runs").querySelectorAll("button").forEach((b) => (b.onclick = () => choose(s, +b.dataset.i)));
  $("legend").innerHTML = run.flows.map((f, i) => '<span><i style="background:' + C[i] + '"></i>' + esc(f) + "</span>").join("") + '<span><i class="x">&#215;</i>lost</span>';
  document.querySelectorAll("#scenarios button").forEach((b, i) => b.setAttribute("aria-pressed", DATA[i] === s));
  // Open the packet nearest the scrubber that a reader would want to see.
  let i = lower(t);
  for (let k = i; k < Math.min(rec.n, i + 80); k++) if (rec.flow[k] === 0 && rec.at[k + 1] - rec.at[k] > 50) { i = k; break; }
  select(Math.min(i, rec.n - 1));
  history.replaceState(null, "", "#" + s.id + "/" + s.runs.indexOf(run));
  draw();
}
function setPlay(p) {
  playing = p;
  $("play").textContent = p ? "Pause" : "Play";
  if (!p) return;
  let last = performance.now();
  const tick = (now) => {
    if (!playing) return;
    seek(t + ((now - last) / 1000) * span * 0.22);
    last = now;
    if (t >= run.duration) setPlay(false); else requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}
const zoom = (k) => { span = Math.max(0.002, Math.min(run.duration, span * k)); draw(); };
function drag(el, start, move) {
  el.addEventListener("pointerdown", (e) => {
    el.setPointerCapture(e.pointerId);
    const s = start(e);
    el.onpointermove = (m) => move(m, s);
    el.onpointerup = el.onpointercancel = (u) => { el.onpointermove = null; el.onpointerup = el.onpointercancel = null; if (s && s.end) s.end(u); };
  });
}
drag($("charts"), (e) => { toChart(e); return {}; }, toChart);
function toChart(e) {
  const r = $("charts").getBoundingClientRect(), { left, right } = chartGeom(r.width);
  seek(((e.clientX - r.left - left) / (right - left)) * run.duration);
}
drag($("loom"), (e) => {
  const s = { x: e.clientX, t, moved: false };
  s.end = (u) => { if (!s.moved) pick(u); };
  return s;
}, (e, s) => {
  if (Math.abs(e.clientX - s.x) > 4) s.moved = true;
  if (s.moved) { const r = $("loom").getBoundingClientRect(); seek(s.t - ((e.clientX - s.x) / (r.width - 100)) * span); }
});
function pick(e) {
  const r = $("loom").getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
  let best = -1, bd = 14;
  for (const [i, x0, y0, x1, y1] of hits) {
    const dx = x1 - x0, dy = y1 - y0, l = dx * dx + dy * dy || 1, u = Math.max(0, Math.min(1, ((x - x0) * dx + (y - y0) * dy) / l));
    const d = Math.hypot(x - x0 - u * dx, y - y0 - u * dy);
    if (d < bd) { bd = d; best = i; }
  }
  if (best >= 0) { select(best); draw(); }
}
$("loom").addEventListener("wheel", (e) => { e.preventDefault(); if (Math.abs(e.deltaX) > Math.abs(e.deltaY)) seek(t + (e.deltaX / 900) * span); else zoom(Math.exp(e.deltaY / 400)); }, { passive: false });
$("loom").onkeydown = (e) => { if (e.key === "ArrowRight") step(1); else if (e.key === "ArrowLeft") step(-1); else return; e.preventDefault(); };
$("charts").onkeydown = (e) => { const d = { ArrowRight: 1, ArrowLeft: -1, PageUp: 10, PageDown: -10 }[e.key]; if (d) { seek(t + (d * span) / 10); e.preventDefault(); } };
$("back").onclick = () => step(-1); $("fwd").onclick = () => step(1);
$("play").onclick = () => setPlay(!playing);
$("in").onclick = () => zoom(0.6); $("out").onclick = () => zoom(1 / 0.6);
new ResizeObserver(draw).observe($("loom"));
$("scenarios").innerHTML = DATA.map((s, i) => '<li><button data-i="' + i + '"><b>' + (i + 1) + "</b><span>" + esc(s.title) + "</span></button></li>").join("");
document.querySelectorAll("#scenarios button").forEach((b) => (b.onclick = () => { setPlay(false); choose(DATA[+b.dataset.i], 0); }));
const [id, ri] = location.hash.slice(1).split("/"), first = DATA.find((s) => s.id === id) || DATA[0];
choose(first, first.runs[+ri] ? +ri : 0);
