import { $, api, el, guarded, hms, onTheme, toast, whenSignedOut } from '/common.js';
import { initGate, showGate } from '/gate.js';
import { initBattle, showBattle } from '/battle.js';
import { initLab, labVerdict } from '/lab.js';
import { NetworkMap, drawTimeline } from '/map.js';
import { showReport } from '/report.js';
import { initTour } from '/tour.js';

const PAGES = ['live', 'lab', 'battle', 'evaluation', 'report', 'rules', 'log'];
let me = null, info = null, map = null, state = null;
let alerts = [], cursor = { run: 0, flow: 0, alert: 0 }, chosen = null, follow = true;
let lastUpdate = 0, polling = null, pendingResult = null;

const isAdmin = () => me.role === 'admin';
whenSignedOut(() => { if (me) location.reload(); });

// ---- start and sign in -------------------------------------------------------
initGate(start);
$('logout').onclick = guarded(async () => { await api('/api/logout', {}); location.reload(); });

async function start() {
  const session = await api('/api/session');
  $('gate').hidden = !!session.user;
  if (!session.user) showGate(session);
  if (!session.user) return;
  me = session;
  info = await api('/api/info');
  $('top').hidden = false;
  $('who').textContent = `${me.user} (${me.role})`;
  $('scenario').replaceChildren(...info.scenarios.map(s => el('option', { value: s.id }, s.title)));
  $('speed').replaceChildren(...info.speeds.map(s => el('option', { value: s }, `${s}×`)));
  $('tune-rule').replaceChildren(...Object.entries(info.rules).map(([k, r]) => el('option', { value: k }, r.title)));
  $('tune-rule').value = 'repeated_attempts';
  map = new NetworkMap($('map'));
  map.setHosts(info.hosts);
  pickScenario();
  showDetail();
  initLab(info, () => { location.hash = '#live'; poll(); });
  $('battle-tab').hidden = !isAdmin();
  if (isAdmin()) initBattle(info);
  initTour(isAdmin(), { play: playScenario, open: page => { location.hash = '#' + page; }, tamper: tamperDemo }, guarded);
  route();
  poll();
}

function route() {
  if (!me) return;
  let page = PAGES.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'live';
  if (page === 'battle' && !isAdmin()) page = 'live';
  showBattle(page === 'battle');
  for (const p of PAGES) $('page-' + p).hidden = p !== page;
  document.querySelectorAll('nav a').forEach(a => a.hash === '#' + page ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  if (page === 'live' && state) requestAnimationFrame(() => drawTimeline($('timeline'), state, alerts));
  if (page === 'report') showReport(state, alerts, info, me.user);
  if (page === 'evaluation') guarded(showEvaluation)();
  if (page === 'rules') guarded(showRules)();
  if (page === 'log') guarded(showLog)();
}
addEventListener('hashchange', route);

// ---- live replay ---------------------------------------------------------------
function pickScenario() {
  const s = info.scenarios.find(x => x.id === $('scenario').value);
  $('watch').textContent = s.watch;
  $('speed').value = s.speed;
}
$('scenario').onchange = pickScenario;
const setMode = mode => { document.querySelector(`input[name=mode][value=${mode}]`).checked = true; };
async function playScenario(scenario, mode, speed) {
  $('scenario').value = scenario;
  pickScenario();
  setMode(mode);
  $('speed').value = speed;
  location.hash = '#live';
  await api('/api/replay', { action: 'start', scenario, speed, mode });
  poll();
}
$('play').onclick = guarded(() => playScenario($('scenario').value,
  document.querySelector('input[name=mode]:checked').value, +$('speed').value));
$('pause').onclick = guarded(async () => { await api('/api/replay', { action: state.status === 'paused' ? 'resume' : 'pause' }); poll(); });
$('stop').onclick = guarded(async () => { await api('/api/replay', { action: 'stop' }); poll(); });
$('speed').onchange = guarded(async () => {
  if (['running', 'paused'].includes(state?.status)) await api('/api/replay', { action: 'speed', speed: +$('speed').value });
});
$('import').onclick = () => $('file').click();
$('file').onchange = guarded(async e => {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  if (file.size > 2_000_000) throw new Error('The file is larger than 2 MB.');
  const r = await api('/api/import', file, true);
  const first = r.examples[0];
  $('watch').textContent = `Imported file with ${r.accepted} records.` +
    (r.rejected ? ` ${r.rejected} rows were refused, the first on line ${first.line}: ${first.reason}.` : '');
  poll();
});

async function poll() {
  clearTimeout(polling);
  let wait = 1000;
  try {
    const s = await api(`/api/state?run=${cursor.run}&flow=${cursor.flow}&alert=${cursor.alert}`);
    clearTimeout(polling);
    update(s);
    if (s.status === 'running') wait = 250;
  } catch (e) { toast(e.message); wait = 3000; }
  polling = setTimeout(poll, wait);
}

function update(s) {
  const fresh = s.run !== cursor.run;
  if (fresh) {
    alerts = []; chosen = null; follow = true; map.reset();
    if (s.run) { $('speed').value = s.speed; setMode(s.mode); }
  }
  const ended = s.results && (fresh || !state?.results);
  const joined = fresh && cursor.run === 0 && s.status !== 'running';
  const spread = Math.min(1000, Math.max(250, performance.now() - lastUpdate));
  lastUpdate = performance.now();
  state = s;
  cursor = { run: s.run, flow: s.flow_cursor, alert: s.alert_count };
  alerts.push(...s.alerts);
  if (!joined) { map.addFlows(s.flows, spread); s.alerts.forEach(a => map.addAlert(a)); }
  map.setBlocks(s.blocks, s.shields);
  const active = ['running', 'paused'].includes(s.status);
  $('n-seen').textContent = s.totals.seen;
  $('n-alerts').textContent = alerts.length;
  $('n-blocked').textContent = s.totals.blocked;
  $('n-through').textContent = s.totals.attack_passed;
  $('through-box').hidden = s.run > 0 && !s.labelled;      // unknown without labels
  $('clock').textContent = s.clock ? hms(s.clock) : '--:--:--';
  $('status').textContent = { idle: 'Ready', running: s.mode === 'ips' ? 'Detecting and blocking' : 'Detecting only', paused: 'Paused', finished: 'Finished', stopped: 'Stopped' }[s.status];
  $('pause').disabled = $('stop').disabled = !active;
  $('pause').textContent = s.status === 'paused' ? 'Resume' : 'Pause';
  drawTimeline($('timeline'), s, alerts);
  showBlocks(s);
  if (s.attack && !s.results && fresh) $('watch').textContent = 'Your attack is hidden among normal traffic. Will it be noticed?';
  if (ended) showOutcome(s);
  if (ended && location.hash === '#report') showReport(state, alerts, info, me.user);
  if (fresh || s.alerts.length) {
    if (follow && alerts.length) chosen = alerts.at(-1).id;
    showAlerts(); showDetail();
  }
}
const redraw = () => state && drawTimeline($('timeline'), state, alerts);
addEventListener('resize', redraw);
onTheme(redraw);

// One line under the controls that says how the replay ended.
function showOutcome(s) {
  const lab = labVerdict(s), rows = s.results.attackers, caught = rows.filter(a => a.rule).length;
  let good = true, text;
  if (s.status === 'stopped') text = 'Stopped early. The report covers the part that was played.';
  else if (lab) { good = lab.caught; text = lab.text + (lab.right === null ? '' : lab.right ? ' You guessed right.' : ' You guessed wrong.'); }
  else if (!s.labelled) text = `Finished with ${alerts.length} alerts.`;
  else if (!rows.length) { good = !alerts.length; text = good ? 'Finished. No attack was present and nothing was flagged.' : 'Finished. No attack was present, so these alerts are false alarms.'; }
  else {
    good = caught === rows.length;
    const through = rows.reduce((n, a) => n + a.passed, 0), stopped = rows.reduce((n, a) => n + a.stopped, 0);
    text = `Finished. ${caught} of ${rows.length} attacks detected, ${stopped} attack connections stopped, ${through} let through.`;
  }
  $('watch').replaceChildren(el('div', { class: 'outcome' + (good ? '' : ' bad') }, el('span', {}, text),
    lab ? el('a', { class: 'button small', href: '#lab' }, 'Try another attack') : null,
    el('a', { class: 'button small', href: '#report' }, 'Open report')));
}

function showBlocks(s) {
  $('blocks-panel').hidden = !s.blocks.length && !s.shields.length;
  const focused = document.activeElement?.dataset?.src;
  $('blocks').replaceChildren(
    ...s.shields.map(x => el('li', {}, el('span', {}, `${x.dst} port ${x.port} shielded`,
      el('small', {}, `${x.left} s, ${x.dropped} stopped`)))),
    ...s.blocks.map(b => {
      const button = isAdmin() ? el('button', { class: 'small', onclick: guarded(async () => { await api('/api/firewall', { action: 'unblock', src: b.src }); poll(); }) }, 'Unblock') : null;
      if (button) button.dataset.src = b.src;
      return el('li', {}, el('span', {}, b.src, el('small', {}, `${b.left} s, ${b.dropped} stopped`)), button);
    }));
  if (focused) [...$('blocks').querySelectorAll('button')].find(b => b.dataset.src === focused)?.focus();
}

function showAlerts() {
  $('alerts').replaceChildren(...(alerts.length ? alerts.toReversed().slice(0, 200).map(a => el('li', {},
    el('button', { 'aria-pressed': String(a.id === chosen), onclick: () => { chosen = a.id; follow = a.id === alerts.at(-1).id; showAlerts(); showDetail(); } },
      el('time', {}, hms(a.time)), el('b', {}, a.title), el('span', { class: 'sev ' + a.severity }, a.severity),
      el('small', {}, `${a.src} to ${a.dst_name || a.dst}`)))) : [el('li', { class: 'empty' }, 'No alerts so far.')]));
}

function showDetail() {
  const a = alerts.find(x => x.id === chosen), box = $('detail');
  if (!a) {
    box.replaceChildren(el('h2', {}, 'Why was it flagged?'),
      el('p', { class: 'empty' }, 'When a rule fires, the evidence behind the decision appears here.'));
    return;
  }
  const chip = e => a.rule === 'host_sweep' ? (info.hosts[e.dst]?.name || e.dst)
    : a.rule === 'repeated_attempts' ? hms(e.time) : a.rule === 'syn_flood' ? e.src : a.rule === 'decoy_contact' ? `port ${e.port}` : e.port;
  const what = { host_sweep: 'Machines contacted', repeated_attempts: 'Failed attempts at', syn_flood: 'Latest sources', decoy_contact: 'Tried on the decoy' }[a.rule] || 'Ports tried, in order';
  const canBlock = isAdmin() && a.outcome === 'DETECTED' && /^\d/.test(a.src) && state.status === 'running';
  box.replaceChildren(
    el('h2', {}, a.title),
    el('p', {}, a.reason),
    el('p', { class: 'action' + (a.outcome === 'DETECTED' ? '' : ' stopped') }, a.action),
    el('div', {}, el('span', { class: 'empty' }, what),
      el('ul', { class: 'chips' }, ...a.evidence.map(e => el('li', { class: e.outcome === 'OK' ? 'ok' : '', title: `${e.time}  ${e.src} to ${e.dst}:${e.port}  ${e.outcome}` }, String(chip(e)))))),
    el('p', {}, a.meaning),
    el('p', {}, el('b', {}, 'Next step: '), a.advice),
    el('dl', { class: 'facts' },
      el('dt', {}, 'Time'), el('dd', {}, a.time.replace('T', ' ').replace('Z', ' UTC, simulated')),
      el('dt', {}, 'Source'), el('dd', {}, a.src_name ? `${a.src} (${a.src_name})` : a.src),
      el('dt', {}, 'Destination'), el('dd', {}, (a.dst_name ? `${a.dst} (${a.dst_name})` : a.dst) + (a.port ? `, port ${a.port}` : '')),
      el('dt', {}, 'ATT&CK'), el('dd', {}, a.technique)),
    canBlock ? el('div', {}, el('button', { class: 'small', onclick: guarded(async () => { await api('/api/firewall', { action: 'block', src: a.src }); poll(); }) }, 'Block this source')) : '');
}

// ---- evaluation -------------------------------------------------------------------
async function showEvaluation() {
  const { ips, ids } = await api('/api/evaluate'), t = ips.total;
  const percent = x => x === null ? 'n/a' : Math.round(x * 100) + '%';
  $('eval-numbers').replaceChildren(...[
    [`${t.tp} of ${t.tp + t.fn}`, 'attacks caught'],
    [`${t.fp} of ${t.fp + t.tn}`, 'harmless sources wrongly flagged'],
    [percent(t.precision), 'of flagged sources were real attacks'],
    [`${ids.total.attack_passed} → ${t.attack_passed}`, 'attack connections let through, before and after blocking'],
  ].map(([n, label]) => el('div', { class: 'panel' }, el('b', {}, n), el('span', {}, label))));
  const head = ['Traffic', 'Attacks caught', 'False alarms', 'Attack connections stopped', 'Normal connections stopped'];
  $('eval-table').replaceChildren(
    el('thead', {}, el('tr', {}, ...head.map((h, i) => el('th', { class: i ? 'num' : '' }, h)))),
    el('tbody', {}, ...ips.rows.map(r => el('tr', {},
      el('td', {}, r.title,
        r.missed.length ? el('small', {}, 'Missed: ' + r.missed.join(', ').replaceAll('_', ' ')) : null,
        r.false_alarms.length ? el('small', {}, 'False alarm: ' + r.false_alarms.join(', ')) : null),
      el('td', { class: 'num' }, r.tp + r.fn ? `${r.tp} of ${r.tp + r.fn}` : 'none present'),
      el('td', { class: 'num' }, r.fp),
      el('td', { class: 'num' }, r.attack_total ? `${r.attack_total - r.attack_passed} of ${r.attack_total}` : '0'),
      el('td', { class: 'num' }, `${r.normal_dropped} of ${r.normal_total}`)))));
  await showTuning();
}
$('tune-rule').onchange = guarded(showTuning);

async function showTuning() {
  const t = await api('/api/tune?rule=' + $('tune-rule').value);
  const now = t.points.find(p => p.threshold === t.current), n = now.false_alarms;
  $('tune-note').textContent = `At the current limit of ${t.current}, this rule catches ${now.caught} of ${now.attacks} matching attacks, with ${n} false alarm${n === 1 ? '' : 's'}. A lower limit is stricter, but it can disturb harmless users.`;
  const columns = (title, key, max, color) => {
    const W = 1000, H = 170, base = 140, NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    const add = (tag, attrs, text) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (text !== undefined) n.textContent = text; svg.append(n); return n; };
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', title + ': ' + t.points.map(p => `limit ${p.threshold}, ${p[key]}`).join('; '));
    add('text', { x: 0, y: 14, class: 'title' }, title);
    add('line', { x1: 0, x2: W, y1: base, y2: base, stroke: 'var(--line)' });
    const step = W / t.points.length;
    t.points.forEach((p, i) => {
      const x = i * step + step / 2, h = max ? p[key] / max * 92 : 0, current = p.threshold === t.current;
      if (current) add('rect', { x: x - step / 2 + 4, y: 24, width: step - 8, height: H - 24, fill: 'var(--page)', rx: 4 });
      if (h) add('path', { d: `M${x - 12} ${base}V${base - h + 4}q0-4 4-4h16q4 0 4 4V${base}z`, fill: color });
      add('text', { x, y: base - h - 6, 'text-anchor': 'middle', class: 'value' }, p[key]);
      add('text', { x, y: base + 18, 'text-anchor': 'middle' }, current ? `${p.threshold} (now)` : p.threshold);
      const hover = add('rect', { x: x - step / 2, y: 20, width: step, height: H - 20, fill: 'transparent' });
      const tip = document.createElementNS(NS, 'title');
      tip.textContent = `Limit ${p.threshold}: ${p.caught} of ${p.attacks} attacks caught, ${p.false_alarms} false alarms`;
      hover.append(tip);
    });
    return svg;
  };
  $('tune-charts').replaceChildren(
    columns('Attacks caught, by limit', 'caught', now.attacks, 'var(--ok)'),
    columns('False alarms, by limit', 'false_alarms', Math.max(4, ...t.points.map(p => p.false_alarms)), 'var(--stop)'));
}

// ---- rules ----------------------------------------------------------------------------
async function showRules() {
  const { current } = await api('/api/rules'), locked = !isAdmin(), form = $('rules-form');
  $('rules-note').textContent = locked
    ? 'You are signed in as an analyst, so these settings are read-only.'
    : 'Changes are saved, written to the security log, and used from the next replay on.';
  const number = (rule, key, label) => el('label', {}, label, el('input', { type: 'number', name: `${rule}.${key}`,
    min: key === 'threshold' && info.rules[rule].least || info.limits[key][0], max: info.limits[key][1], value: current[rule][key], required: true, disabled: locked }));
  const list = (key, label) => el('label', {}, label, el('input', { name: key, value: current[key].join(', '), disabled: locked, autocomplete: 'off' }));
  form.replaceChildren(
    ...Object.entries(info.rules).map(([id, r]) => el('div', { class: 'panel rule' },
      el('div', {}, el('h2', {}, el('label', {}, el('input', { type: 'checkbox', name: `${id}.enabled`, checked: current[id].enabled, disabled: locked }), r.title)),
        el('p', {}, r.about)),
      number(id, 'threshold', 'Limit'), number(id, 'window', 'Within seconds'), number(id, 'block', id === 'syn_flood' ? 'Shield seconds' : 'Block seconds'))),
    el('div', { class: 'panel lists' }, list('trusted', 'Trusted: may contact many machines'), list('never_block', 'Never block: alert only'), list('decoys', 'Decoys: any contact is an alarm')),
    locked ? '' : el('div', { class: 'actions' }, el('button', { class: 'main' }, 'Save rules'),
      el('button', { type: 'button', onclick: guarded(async () => { await api('/api/rules', { reset: true }); await showRules(); toast('Default rules restored.'); }) }, 'Restore defaults')));
}
$('rules-form').addEventListener('submit', e => {
  e.preventDefault();
  const form = e.target, settings = {};
  for (const id in info.rules) settings[id] = { enabled: form.elements[`${id}.enabled`].checked,
    ...Object.fromEntries(['threshold', 'window', 'block'].map(k => [k, form.elements[`${id}.${k}`].value])) };
  for (const k of ['trusted', 'never_block', 'decoys']) settings[k] = form.elements[k].value.split(/[\s,]+/).filter(Boolean);
  guarded(async () => { await api('/api/rules', { settings }); toast('Rules saved. Play again to use them.'); })();
});

// ---- security log -----------------------------------------------------------------------
const resultBox = (ok, ...content) => el('div', { class: 'panel result' + (ok ? '' : ' bad'), role: 'status' }, ...content);

async function tamperDemo() {
  const r = await api('/api/audit/tamper-demo', {});
  pendingResult = resultBox(r.result.ok, el('b', {}, r.result.message),
    el('p', {}, `In a copy of the log, line ${r.line} (${r.event}) was changed from ${r.before} to ${r.after}. The real log was not touched.`));
  if (location.hash === '#log') await showLog(); else location.hash = '#log';
}

async function showLog() {
  const body = $('log-body');
  if (!isAdmin()) {
    body.replaceChildren(el('div', { class: 'panel result' }, 'Only the admin may read the security log.'));
    return;
  }
  const { entries } = await api('/api/audit');
  const result = pendingResult ?? '';
  pendingResult = null;
  const describe = e => Object.entries(e.details || {}).filter(([, v]) => v !== null)
    .map(([k, v]) => `${k.replaceAll('_', ' ')}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ');
  body.replaceChildren(
    el('div', { class: 'actions' },
      el('button', { class: 'main', onclick: guarded(async () => { const r = await api('/api/audit/verify', {}); pendingResult = resultBox(r.ok, el('b', {}, r.message)); await showLog(); }) }, 'Check the log'),
      el('button', { onclick: guarded(tamperDemo) }, 'Try to tamper with a copy')),
    result,
    el('div', { class: 'panel scroll' }, el('table', {},
      el('thead', {}, el('tr', {}, ...['Line', 'Time (UTC)', 'Event', 'Outcome', 'User', 'Details'].map(h => el('th', {}, h)))),
      el('tbody', {}, ...entries.map(e => el('tr', {}, el('td', {}, e.seq ?? ''), el('td', {}, (e.time || '').slice(0, 19).replace('T', ' ')),
        el('td', {}, e.event), el('td', {}, e.outcome), el('td', {}, e.user ?? ''), el('td', {}, describe(e))))))));
}

guarded(start)();
