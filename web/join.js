// Class battle, phone side: join with a code, design attacks, see the result.
import { $, api, el, plural, toast } from '/common.js';

const PACE = 5;                    // simulated seconds per real second
const join = $('join-form'), form = $('attack-form');
let options = null, kind = null, me = null, timer = null;

const show = id => ['join-form', 'waiting', 'arena'].forEach(x => { $(x).hidden = x !== id; });
const clock = s => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
const seconds = s => s >= 90 ? `${Math.round(s / 60)} min` : s >= 10 ? `${Math.round(s)} s` : `${+s.toFixed(s < 1 ? 2 : 1)} s`;

// The pace slider is logarithmic, because 0.1 s and 60 s both matter.
function gap() {
  const [low, high] = kind.gap;
  return +(low * (high / low) ** (form.elements.gap.value / 100)).toFixed(3);
}

function describe() {
  const count = +form.elements.count.value;
  $('count-text').textContent = count;
  $('gap-text').textContent = `one every ${seconds(gap())}`;
  $('length').textContent = `Takes about ${seconds(Math.max(1, count * gap() / PACE))} on your clock. Full marks need ${kind.goal}.`;
}

function chooseKind(id) {
  kind = options.attacks.find(a => a.id === id);
  $('about').textContent = kind.about;
  $('unit').textContent = kind.unit[0].toUpperCase() + kind.unit.slice(1);
  const { count, gap: pace } = form.elements;
  [count.min, count.max] = kind.count;
  count.value = Math.round(kind.goal / 2);
  pace.value = 30;
  describe();
}

async function prepare() {
  options = await api('/api/battle/options');
  form.elements.target.replaceChildren(...options.targets.map(t => el('option', { value: t.id }, t.name)));
  $('kinds').append(...options.attacks.map((a, i) => el('label', {},
    el('input', { type: 'radio', name: 'kind', value: a.id, checked: !i, onchange: () => chooseKind(a.id) }), el('span', {}, a.title))));
  chooseKind(options.attacks[0].id);
}

function showAttack(a) {
  const box = $('my-attack');
  box.hidden = !a;
  if (!a) return;
  box.className = 'panel my-attack ' + a.state;
  const title = { running: `${a.title} under way`, caught: 'You were caught', escaped: 'You escaped' }[a.state];
  const key = a.state + a.passed + a.points;
  if (box.dataset.key === key) return;            // so a screen reader is not repeated to
  box.dataset.key = key;
  box.replaceChildren(el('b', {}, title),
    el('progress', { max: a.count, value: a.passed, 'aria-label': 'Connections that got through' }),
    el('span', {}, `${a.passed} of ${a.count} got through` + (a.state === 'running' ? '' : `, ${plural(a.points, 'point')}`)),
    a.text ? el('p', {}, a.text) : null);
}

function render() {
  if (me.phase === 'running') {
    show('arena');
    $('my-points').textContent = me.points;
    $('my-rank').textContent = me.points ? `${me.rank} of ${me.players}` : '-';
    $('my-left').textContent = clock(me.left);
    showAttack(me.launch);
    const busy = me.launch?.state === 'running';
    $('launch').disabled = busy || me.wait > 0;
    $('launch').textContent = busy ? 'Attack under way' : 'Launch';
    return;
  }
  show('waiting');
  const over = me.phase === 'finished';
  $('hello').textContent = over ? (me.points ? `${me.name}, place ${me.rank}` : `Well tried, ${me.name}`) : `You are in, ${me.name}`;
  $('wait-text').textContent = over ? `The battle is over. Your best attack scored ${plural(me.points, 'point')} out of 100.`
    : 'Look at the big screen. The battle starts when the host presses the button.';
}

async function poll() {
  clearTimeout(timer);
  if (document.hidden) return;                    // picked up again when visible
  let wait = 2000;
  try {
    me = await api('/api/battle/me');
    if (!options) await prepare();
    render();
    if (me.phase === 'finished') wait = 8000;
  } catch (e) {
    if (e.status === 401) { showJoin(); return; }
    wait = 4000;
  }
  timer = setTimeout(poll, wait);
}
document.addEventListener('visibilitychange', () => { if (!document.hidden && me) poll(); });

function showJoin() {
  const known = location.hash.slice(1, 7).toUpperCase();
  me = null;
  show('join-form');
  if (known) join.elements.code.value = known;
  join.elements[known ? 'nickname' : 'code'].focus();
}

function joinError(text) {
  const box = join.querySelector('.error');
  box.replaceChildren(...(text ? [el('b', { 'aria-hidden': 'true' }, '!'), el('span', {}, text)] : []));
  box.classList.toggle('shown', !!text);
}
join.addEventListener('input', () => joinError(''));
join.addEventListener('submit', async e => {
  e.preventDefault();
  const button = join.querySelector('.main');
  button.disabled = true;
  try {
    await api('/api/battle/join', { code: join.elements.code.value, nickname: join.elements.nickname.value });
    await poll();
  } catch (err) { joinError(err.message); }
  button.disabled = false;
});

form.addEventListener('input', describe);
form.addEventListener('submit', async e => {
  e.preventDefault();
  $('launch').disabled = true;
  try {
    await api('/api/battle/attack', { attack: { kind: kind.id, target: form.elements.target.value, count: +form.elements.count.value, gap: gap() } });
    scrollTo({ top: 0, behavior: 'smooth' });
  } catch (err) { toast(err.message); }
  poll();
});

poll();
