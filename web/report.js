// A printable incident report of the latest replay.
import { $, el, hms } from '/common.js';

export function showReport(state, alerts, info, user) {
  const box = $('report-body'), print = $('print');
  const ready = state && state.run && state.results;
  print.disabled = !ready;
  if (!ready) {
    box.replaceChildren(el('p', { class: 'panel result' }, state?.run ? 'The report is ready when the replay ends.' : 'Play some traffic first. The report is written when the replay ends.'));
    return;
  }
  const { attackers } = state.results, t = state.totals;
  const caught = attackers.filter(a => a.rule).length;
  const tile = (n, label) => el('div', { class: 'panel' }, el('b', {}, n), el('span', {}, label));
  const table = (heads, rows) => el('div', { class: 'panel scroll' }, el('table', {},
    el('thead', {}, el('tr', {}, ...heads.map(h => el('th', {}, h)))),
    el('tbody', {}, ...rows.map(r => el('tr', {}, ...r.map(c => el('td', {}, c)))))));
  const verdict = !state.labelled ? `${alerts.length} alerts were raised. This traffic has no truth labels, so missed attacks are unknown.`
    : !attackers.length ? (alerts.length ? 'No attack was present, but alerts were raised. They are false alarms.' : 'No attack was present, and nothing was flagged.')
      : caught === attackers.length ? 'Every attack in this traffic was detected.' : `${attackers.length - caught} of ${attackers.length} attacks were not detected.`;
  const used = [...new Set(alerts.map(a => a.rule))];
  box.replaceChildren(
    el('div', { class: 'panel paper' }, el('h2', {}, state.title),
      el('p', {}, verdict),
      el('dl', { class: 'facts' },
        el('dt', {}, 'Simulated period'), el('dd', {}, `until ${state.clock.replace('T', ' ').replace('Z', '')} UTC, ${Math.round(state.elapsed)} seconds`),
        el('dt', {}, 'Mode'), el('dd', {}, state.mode === 'ips' ? 'Detect and block' : 'Detect only'),
        el('dt', {}, 'Ending'), el('dd', {}, state.status === 'finished' ? 'Played to the end' : 'Stopped early'),
        el('dt', {}, 'Prepared by'), el('dd', {}, `${user}, ${new Date().toLocaleString()}`))),
    el('div', { class: 'tiles' }, tile(t.seen, 'connections seen'), tile(alerts.length, 'alerts'),
      tile(t.blocked, 'connections stopped'), state.labelled ? tile(t.attack_passed, 'attack connections let through') : ''),
    ...(attackers.length ? [el('h2', {}, 'Attackers'), table(['Attack', 'Source', 'Started', 'Noticed after', 'Let through', 'Stopped'],
      attackers.map(a => [a.title, a.src, hms(a.time), a.rule ? `${a.caught_after} s` : 'Not detected', a.passed, a.stopped]))] : []),
    ...(alerts.length ? [el('h2', {}, 'Alerts and responses'), table(['Time', 'Alert', 'What happened', 'Response'],
      alerts.map(a => [hms(a.time), `${a.title} (${a.severity})`, a.reason, a.action])),
    el('h2', {}, 'What to do next'), table(['Finding', 'Closest MITRE ATT&CK technique', 'Recommendation'],
      used.map(r => [info.rules[r].title, info.rules[r].technique, info.rules[r].advice]))] : []),
    el('p', { class: 'note' }, 'All traffic is simulated. This report comes from a teaching prototype.'));
}
$('print').onclick = () => window.print();
