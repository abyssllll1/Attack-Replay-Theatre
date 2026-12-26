// Attack Lab: design an attack, guess the outcome, watch it happen.
import { $, el, api, guarded, plural } from '/common.js';

const PRESETS = {
  port_scan: [['Noisy', 25, .3], ['Careful', 25, 20], ['Very patient', 25, 58]],
  repeated_attempts: [['Fast', 40, .8], ['Just under the limit', 5, 2], ['Slow', 30, 7]],
  host_sweep: [['Fast', 10, .6], ['Only a few', 5, 1], ['Slow', 10, 5]],
  syn_flood: [['Massive', 900, .02], ['Medium', 400, .05], ['Trickle', 150, .1]],
};
const history = [];
let info = null, launch = null, pending = null, handled = 0;

const form = $('lab-form');
const field = name => form.elements[name];

function limits() { return info.lab[field('kind').value]; }

function describe() {
  const count = +field('count').value, gap = +field('gap').value;
  if (!count || !gap) { $('lab-sum').textContent = ''; return; }
  const total = count * gap;
  const time = total >= 120 ? `${Math.round(total / 60)} minutes` : `${Math.max(1, Math.round(total))} seconds`;
  $('lab-sum').textContent = `The attack lasts about ${time} of simulated time.`;
}

function changeKind() {
  const kind = field('kind').value, l = limits();
  $('lab-about').textContent = info.rules[kind].about;
  $('lab-unit').textContent = l.unit[0].toUpperCase() + l.unit.slice(1);
  [field('count').min, field('count').max] = l.count;
  [field('gap').min, field('gap').max] = l.gap;
  $('lab-count-hint').textContent = `${l.count[0]} to ${l.count[1]}`;
  $('lab-gap-hint').textContent = `${l.gap[0]} to ${l.gap[1]}`;
  $('lab-presets').replaceChildren(...PRESETS[kind].map(([name, count, gap]) =>
    el('button', { type: 'button', class: 'small', onclick: () => { field('count').value = count; field('gap').value = gap; describe(); } }, name)));
  [, field('count').value, field('gap').value] = PRESETS[kind][0];
  describe();
}

export function initLab(data, onLaunch) {
  info = data; launch = onLaunch;
  field('kind').replaceChildren(...Object.keys(info.lab).map(k => el('option', { value: k }, info.rules[k].title)));
  field('target').replaceChildren(...Object.entries(info.hosts).filter(([, h]) => h.zone === 'server')
    .map(([ip, h]) => el('option', { value: ip }, h.name)));
  field('target').value = '10.10.0.20';
  changeKind();
  showHistory();
}
field('kind').onchange = changeKind;
form.addEventListener('input', describe);
form.addEventListener('submit', e => {
  e.preventDefault();
  guarded(async () => {
    const attack = { kind: field('kind').value, target: field('target').value, count: +field('count').value, gap: +field('gap').value };
    await api('/api/replay', { action: 'attack', mode: 'ips', attack });
    pending = { attack, guess: form.elements.guess.value };
    launch();
  })();
});

// Called with every state. Returns the verdict once a lab attack has ended.
export function labVerdict(state) {
  if (!state.attack || state.status !== 'finished') return null;
  const a = state.results.attackers[0], caught = !!a.rule;
  const text = caught
    ? `Caught after ${a.caught_after} seconds by the ${info.rules[a.rule].title.toLowerCase()} rule. ${plural(a.passed, 'connection')} got through and ${a.stopped} were stopped.`
    : `The attack escaped. ${state.results.why_escaped}`;
  const mine = pending && JSON.stringify(pending.attack) === JSON.stringify(state.attack) ? pending : null;
  if (mine && handled !== state.run) {
    handled = state.run;
    mine.right = (mine.guess === 'caught') === caught;
    history.unshift({ ...mine, caught, text });
    showHistory();
  }
  return { caught, text, right: history[0] && handled === state.run ? history[0].right : null };
}

function showHistory() {
  const right = history.filter(h => h.right).length;
  $('lab-score').textContent = history.length ? `${right} of ${plural(history.length, 'guess').replace('guesss', 'guesses')} right` : '';
  $('lab-history').replaceChildren(...(history.length ? history.map(h => el('li', {},
    el('div', {}, el('b', {}, `${info.rules[h.attack.kind].title} on ${info.hosts[h.attack.target].name}`),
      el('span', { class: 'tag ' + (h.caught ? 'caught' : 'escaped') }, h.caught ? 'Caught' : 'Escaped')),
    el('small', {}, `${h.attack.count} connections, one every ${h.attack.gap} s. You guessed ${h.guess === 'caught' ? 'caught' : 'escapes'}: ${h.right ? 'right' : 'wrong'}.`),
    el('p', {}, h.text))) : [el('li', { class: 'empty' }, 'Your attacks will be listed here. Can you find one that escapes?')]));
}
