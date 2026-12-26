// Class battle, projector side: lobby with QR code, shared map, scoreboard.
import { $, api, el, guarded, onTheme, plural } from '/common.js';
import { NetworkMap, drawTimeline } from '/map.js';

let hosts = {}, map = null, shown = false, timer = null, last = 0, revealed = false;
let state = null, alerts = [], cursor = { run: 0, flow: 0, alert: 0 }, linkFor = '';

const act = (action, more = {}) => guarded(async () => { await api('/api/battle', { action, ...more }); await poll(); });
const clock = s => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

function drawCode(rows) {
  const NS = 'http://www.w3.org/2000/svg', size = rows.length + 8;     // 4 cells of white border
  const svg = document.createElementNS(NS, 'svg'), path = document.createElementNS(NS, 'path');
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'QR code to join the battle');
  svg.setAttribute('shape-rendering', 'crispEdges');
  path.setAttribute('d', rows.flatMap((row, y) => [...row].map((c, x) => c === '1' ? `M${x + 4} ${y + 4}h1v1h-1z` : '')).join(''));
  path.setAttribute('fill', '#000');
  svg.append(path);
  $('battle-qr').replaceChildren(svg);
}

export function initBattle(info) {
  hosts = info.hosts;
  map = new NetworkMap($('battle-map'), { crowd: true });
  $('battle-open').onclick = $('battle-again').onclick = act('open');
  $('battle-close').onclick = act('close');
  $('battle-end').onclick = act('end');
  $('battle-begin').onclick = () => act('begin', { minutes: +$('battle-minutes').value })();
}

export function showBattle(on) {
  shown = on;
  clearTimeout(timer);
  if (on) poll();
}

async function poll() {
  clearTimeout(timer);
  if (!map) return;
  let wait = 1500;
  try {
    const s = await api(`/api/battle?run=${cursor.run}&flow=${cursor.flow}&alert=${cursor.alert}`);
    await update(s);
    if (s.phase === 'running') wait = 300;
  } catch { wait = 3000; }
  clearTimeout(timer);
  if (shown) timer = setTimeout(poll, wait);
}

// The decoy looks like any other server until somebody walks into it.
function setHosts() {
  map.hosts = Object.fromEntries(Object.entries(hosts).map(([ip, h]) => [ip, { ...h, decoy: h.decoy && revealed }]));
}

async function update(s) {
  if (s.run !== cursor.run) { alerts = []; revealed = false; map.reset(); setHosts(); }
  const joined = cursor.run === 0 && s.flow_cursor > 50;        // page opened in the middle
  cursor = { run: s.run, flow: s.flow_cursor, alert: s.alert_count };
  state = s;
  alerts.push(...s.alerts);
  if (!revealed && alerts.some(a => a.rule === 'decoy_contact')) { revealed = true; setHosts(); }

  const over = s.phase === 'finished', playing = s.phase === 'running';
  $('battle-intro').hidden = s.phase !== 'closed';
  $('battle-lobby').hidden = s.phase !== 'lobby';
  $('battle-stage').hidden = !playing && !over;
  $('battle-stage').classList.toggle('over', over);
  if (s.phase === 'lobby') return showLobby(s);
  if (!playing && !over) return;

  map.names = s.names;
  const now = performance.now();
  if (!joined) { map.addFlows(s.flows, Math.min(1000, Math.max(300, now - last))); s.alerts.forEach(a => map.addAlert(a)); }
  last = now;
  map.setBlocks(s.blocks, s.shields);
  $('b-attacks').textContent = s.players.reduce((n, p) => n + p.attacks, 0);
  $('b-caught').textContent = s.alert_count;
  $('b-blocked').textContent = s.totals.blocked;
  $('b-join').textContent = playing ? s.code : '';
  $('b-where').textContent = playing ? `join at ${location.host}/join` : '';
  $('b-left').textContent = clock(s.left);
  $('b-phase').textContent = playing ? 'left' : 'Battle over';
  $('battle-end').hidden = !playing;
  $('battle-again').hidden = !over;
  drawTimeline($('battle-timeline'), s, alerts);
  $('battle-news').replaceChildren(...(s.news.length ? s.news.toReversed().map(n => el('li', {},
    el('span', {}, el('b', {}, n.name), `: ${n.title.toLowerCase()}`),
    el('span', { class: 'tag ' + n.state }, n.state === 'caught' ? 'Caught' : 'Escaped')))
    : [el('li', { class: 'empty' }, 'No attack has ended yet.')]));
  $('battle-board').replaceChildren(...s.players.map((p, i) => el('li', {}, el('i', {}, i + 1), el('b', {}, p.name), el('b', {}, p.points),
    el('small', {}, `${plural(p.attacks, 'attack')}, ${p.escaped} unnoticed${p.busy ? ', attacking now' : ''}`))));
  $('battle-result').hidden = !over;
  if (over) showResult(s);
}

async function showLobby(s) {
  if (linkFor !== s.code) {
    const { link, qr, public: open } = await api('/api/battle/code');
    linkFor = s.code;
    drawCode(qr);
    $('battle-link').textContent = link.replace(/^https?:\/\//, '').split('#')[0];
    $('battle-code').textContent = s.code;
    $('battle-minutes').replaceChildren(...s.minutes.map(m => el('option', { value: m }, `${m} minutes`)));
    $('battle-minutes').value = 5;
    $('battle-note').textContent = open ? 'Tap a name to remove it.'
      : 'This copy runs on your computer only, so phones cannot reach it. Host the battle on your online site, or try it here in a second browser window.';
  }
  $('battle-count').textContent = s.players.length ? `${plural(s.players.length, 'player')} ready` : 'Waiting for players';
  $('battle-begin').disabled = !s.players.length;
  $('battle-names').replaceChildren(...s.players.map(p => el('li', {},
    el('button', { type: 'button', 'aria-label': `Remove ${p.name}`, onclick: act('remove', { name: p.name }) }, p.name))));
}

function showResult(s) {
  const attacks = s.players.reduce((n, p) => n + p.attacks, 0), escaped = s.players.reduce((n, p) => n + p.escaped, 0);
  const [first] = s.players;
  $('battle-result').replaceChildren(
    first?.points ? el('div', {}, el('b', {}, `${first.name} wins`), el('span', {}, `best attack: ${first.points} of 100 points`))
      : el('div', {}, el('b', {}, 'The firewall wins'), el('span', {}, 'no attack scored')),
    el('div', {}, el('b', {}, `${attacks - escaped} of ${attacks}`), el('span', {}, 'attacks were caught')),
    el('div', {}, el('b', {}, s.totals.normal_blocked), el('span', {}, 'honest connections stopped by mistake')));
}
const redraw = () => { if (shown && state?.buckets) drawTimeline($('battle-timeline'), state, alerts); };
addEventListener('resize', redraw);
onTheme(redraw);
