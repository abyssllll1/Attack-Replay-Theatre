// Draws the live network map and the timeline. No data leaves this page.
import { onTheme } from '/common.js';

const C = {};
onTheme(() => {                 // the canvas uses the same colours as the page
  const css = getComputedStyle(document.documentElement);
  for (const k of ['ok', 'bad', 'stop', 'ink', 'muted', 'line', 'surface', 'wall']) C[k] = css.getPropertyValue('--' + k).trim();
});
const FONT = '"Segoe UI", system-ui, sans-serif';
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
const LIFE = 1000;           // milliseconds a dot travels
const MAX_DOTS = 350, MAX_OUTSIDERS = 5;

function fit(canvas) {
  const ratio = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (canvas.width !== Math.round(w * ratio) || canvas.height !== Math.round(h * ratio)) {
    canvas.width = Math.round(w * ratio); canvas.height = Math.round(h * ratio);
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, w, h);
  return [ctx, w, h];
}

export class NetworkMap {
  // With `crowd`, attackers carry nicknames and idle ones make room for new ones.
  constructor(canvas, { crowd = false } = {}) {
    this.canvas = canvas; this.crowd = crowd; this.names = {};
    this.hosts = {};
    this.reset();
    const loop = now => { if (canvas.offsetParent) this.draw(now); requestAnimationFrame(loop); };
    requestAnimationFrame(loop);
  }

  setHosts(hosts) { this.hosts = hosts; this.reset(); }

  reset() {
    this.dots = []; this.outsiders = []; this.strangers = false; this.pulse = {}; this.active = {}; this.forged = 0;
    this.blocks = {}; this.shields = {}; this.wallHit = 0;
  }

  // Many addresses share one symbol, so that a flood stays readable.
  nodeOf(ip) {
    if (this.hosts[ip]) return ip;
    if (ip.startsWith('198.51.100.')) return 'home';
    if (ip.startsWith('192.0.2.')) return 'forged';
    if (this.crowd) this.active[ip] = performance.now();
    if (this.outsiders.includes(ip)) return ip;
    if (this.crowd && this.outsiders.length >= MAX_OUTSIDERS) {
      const idle = i => performance.now() - this.active[i];
      const oldest = this.outsiders.reduce((a, b) => idle(a) > idle(b) ? a : b);
      if (idle(oldest) > 2500) { this.outsiders[this.outsiders.indexOf(oldest)] = ip; return ip; }
    }
    if (this.outsiders.length < MAX_OUTSIDERS) { this.outsiders.push(ip); return ip; }
    this.strangers = true;
    return 'other';
  }

  addFlows(flows, spread) {
    const now = performance.now();
    flows.forEach(([src, dst, port, outcome, verdict], i) => {
      const from = this.nodeOf(src), to = this.nodeOf(dst);
      if (from === 'forged') this.forged = now;
      if (this.dots.length < MAX_DOTS)
        this.dots.push({ from, to, outcome, verdict, at: now + spread * i / flows.length, lane: Math.random() - .5 });
    });
  }

  addAlert(alert) {
    const now = performance.now();
    for (const ip of [alert.src, alert.dst]) if (/^\d/.test(ip)) this.pulse[this.nodeOf(ip)] = now;
  }

  setBlocks(blocks, shields) {
    this.blocks = {}; this.shields = {};
    for (const b of blocks) if (!this.crowd || this.outsiders.includes(b.src)) this.blocks[this.nodeOf(b.src)] = b;
    for (const s of shields) this.shields[this.nodeOf(s.dst)] = s;
  }

  layout(w, h) {
    const pos = {}, top = 34, bottom = h - 14;
    const place = (ids, x, y0, y1) => ids.forEach((id, i) => { pos[id] = { x, y: y0 + (y1 - y0) * (i + .5) / ids.length }; });
    const outside = ['home', ...this.outsiders];
    if (this.forged) outside.push('forged');
    if (this.strangers) outside.push('other');
    const pcs = Object.keys(this.hosts).filter(k => this.hosts[k].zone === 'pc');
    const servers = Object.keys(this.hosts).filter(k => this.hosts[k].zone === 'server');
    const split = top + (bottom - top) * Math.min(.62, Math.max(.42, outside.length / (outside.length + pcs.length)));
    const left = Math.min(170, w * .32), right = w - Math.min(170, w * .32);
    place(outside, left, top, split - 14);
    place(pcs, left, split + 26, bottom);
    place(servers, right, top, bottom);
    return { pos, split, top, bottom, left, right, wall: w / 2 };
  }

  label(id) {
    if (id === 'home') return ['Home users', '198.51.100.x'];
    if (id === 'forged') return ['Forged addresses', '192.0.2.x'];
    if (id === 'other') return [this.crowd ? 'Other players' : 'Other addresses', ''];
    if (this.names[id]) return [this.names[id], id];
    return this.hosts[id] ? [this.hosts[id].name, id] : [id, 'Unknown source'];
  }

  draw(now) {
    const [ctx, w, h] = fit(this.canvas);
    if (w < 50) return;
    const L = this.layout(w, h), small = w < 560;
    ctx.textBaseline = 'middle';
    ctx.font = `600 13px ${FONT}`; ctx.fillStyle = C.muted; ctx.textAlign = 'left';
    ctx.fillText('Outside', 2, 14);
    ctx.fillText('Campus PCs', 2, L.split + 10);
    ctx.textAlign = 'right'; ctx.fillText('Campus servers', w - 2, 14);
    ctx.textAlign = 'center'; ctx.fillText(small ? 'Firewall' : 'Sensor and firewall', L.wall, 14);

    // faint wires to the wall
    ctx.strokeStyle = C.line; ctx.lineWidth = 1;
    for (const id in L.pos) {
      const p = L.pos[id];
      ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(L.wall, this.gate(L, p.y)); ctx.stroke();
    }

    // the wall flashes when it stops something
    const heat = Math.max(0, 1 - (now - this.wallHit) / 350);
    ctx.fillStyle = C.wall; ctx.fillRect(L.wall - 5, L.top - 6, 10, L.bottom - L.top + 6);
    if (heat) { ctx.globalAlpha = heat; ctx.fillStyle = C.stop; ctx.fillRect(L.wall - 7, L.top - 6, 14, L.bottom - L.top + 6); ctx.globalAlpha = 1; }

    this.dots = this.dots.filter(d => now - d.at < LIFE + 450);
    for (const d of this.dots) this.drawDot(ctx, d, now, L);
    for (const id in L.pos) this.drawNode(ctx, id, L.pos[id], now, L, small);
  }

  gate(L, y) { const mid = (L.top + L.bottom) / 2; return mid + (y - mid) * .72; }

  drawDot(ctx, d, now, L) {
    const a = L.pos[d.from], b = L.pos[d.to];
    let t = (now - d.at) / LIFE;
    if (!a || !b || t < 0) return;
    const gate = { x: L.wall, y: (this.gate(L, a.y) + this.gate(L, b.y)) / 2 + d.lane * (d.from === 'forged' ? 90 : 14) };
    if (d.verdict === 'blocked') {
      if (t > .5) {
        if (!d.hit) { d.hit = true; this.wallHit = now; }
        const fade = 1 - (t - .5) / .9;
        if (fade <= 0) return;
        ctx.globalAlpha = fade; ctx.strokeStyle = C.stop; ctx.lineWidth = 3; ctx.lineCap = 'round';
        const x = gate.x - 16, y = gate.y, r = 5;
        ctx.beginPath(); ctx.moveTo(x - r, y - r); ctx.lineTo(x + r, y + r); ctx.moveTo(x + r, y - r); ctx.lineTo(x - r, y + r); ctx.stroke();
        ctx.globalAlpha = 1;
        return;
      }
    } else if (t > 1) return;
    if (calm) t = d.verdict === 'blocked' ? .45 : .75;
    const [p, q, k] = t < .5 ? [a, gate, t * 2] : [gate, b, t * 2 - 1];
    const x = p.x + (q.x - p.x) * k, y = p.y + (q.y - p.y) * k;
    ctx.beginPath(); ctx.arc(x, y, 4.5, 0, 7);
    if (d.outcome === 'OK') { ctx.fillStyle = C.ok; ctx.fill(); }
    else { ctx.fillStyle = C.surface; ctx.fill(); ctx.strokeStyle = C.bad; ctx.lineWidth = 2.5; ctx.stroke(); }
  }

  drawNode(ctx, id, p, now, L, small) {
    const block = this.blocks[id], shield = this.shields[id];
    const age = (now - (this.pulse[id] ?? -1e9)) / 1400;
    if (age < 1) {
      ctx.globalAlpha = 1 - age; ctx.strokeStyle = C.stop; ctx.lineWidth = 3;
      ctx.beginPath(); ctx.arc(p.x, p.y, 11 + age * 26, 0, 7); ctx.stroke(); ctx.globalAlpha = 1;
    }
    const server = this.hosts[id]?.zone === 'server';
    ctx.fillStyle = block ? C.stop : C.surface; ctx.strokeStyle = block || shield ? C.stop : C.ink; ctx.lineWidth = 2.5;
    ctx.beginPath();
    if (server) ctx.rect(p.x - 9, p.y - 9, 18, 18); else ctx.arc(p.x, p.y, 9, 0, 7);
    if (this.hosts[id]?.decoy) ctx.setLineDash([4, 3]);
    ctx.fill(); ctx.stroke(); ctx.setLineDash([]);
    if (block) { ctx.strokeStyle = '#fff'; ctx.beginPath(); ctx.moveTo(p.x - 4, p.y); ctx.lineTo(p.x + 4, p.y); ctx.stroke(); }

    const [name, ip] = this.label(id), rightSide = p.x > L.wall;
    const x = rightSide ? p.x + 17 : p.x - 17;
    ctx.textAlign = rightSide ? 'left' : 'right';
    ctx.fillStyle = C.ink; ctx.font = `600 ${small ? 11 : 13}px ${FONT}`;
    ctx.fillText(name, x, p.y - 8);
    const status = block ? (block.left === null ? 'Blocked' : `Blocked, ${block.left} s left`) : shield ? `Shielded, ${shield.left} s left` : this.hosts[id]?.decoy ? `${ip}, decoy` : ip;
    ctx.fillStyle = block || shield ? C.stop : C.muted;
    ctx.font = `${block || shield ? 600 : 400} ${small ? 10 : 12}px ${FONT}`;
    ctx.fillText(status, x, p.y + 8);
  }
}

export function drawTimeline(canvas, state, alerts) {
  const [ctx, w, h] = fit(canvas);
  if (w < 50 || !state) return;
  const base = h - 16, room = base - 16;
  const max = Math.max(4, ...state.buckets.map(b => b[0] + b[1] + b[2]));
  const step = w / state.buckets.length;
  state.buckets.forEach((b, i) => {
    let y = base;
    [[b[0], C.ok], [b[1], C.bad], [b[2], C.stop]].forEach(([n, color]) => {
      const size = n / max * room;
      ctx.fillStyle = color; ctx.fillRect(i * step, y - size, Math.max(step - 2, 1), size); y -= size;
    });
  });
  ctx.fillStyle = C.line; ctx.fillRect(0, base, w, 1);
  ctx.font = `12px ${FONT}`; ctx.fillStyle = C.muted; ctx.textBaseline = 'alphabetic';
  ctx.textAlign = 'left'; ctx.fillText('0 s', 0, h - 2);
  if (state.duration) {
    ctx.textAlign = 'right'; ctx.fillText(`${Math.round(state.duration)} s`, w, h - 2);
    const x = state.elapsed / state.duration * w;
    ctx.fillStyle = C.ink; ctx.fillRect(Math.min(x, w - 2), 8, 2, base - 8);
    for (const a of alerts) {
      const ax = Math.min(Math.max(a.offset / state.duration * w, 6), w - 6);
      ctx.fillStyle = C.stop; ctx.beginPath(); ctx.moveTo(ax - 6, 0); ctx.lineTo(ax + 6, 0); ctx.lineTo(ax, 10); ctx.fill();
    }
  }
}
