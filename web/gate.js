// First-time setup and sign-in, with clear feedback when something is wrong.
import { $, el, api } from '/common.js';
import { NetworkMap } from '/map.js';

const MIN = 10;
let countdown = null;

function showError(form, text, shake = true) {
  const box = form.querySelector('.error');
  box.replaceChildren(...(text ? [el('b', { 'aria-hidden': 'true' }, '!'), el('span', {}, text)] : []));
  box.classList.toggle('shown', !!text);
  if (text && shake) {
    form.classList.remove('shake');
    void form.offsetWidth;                       // restart the animation
    form.classList.add('shake');
  }
}

// Show/hide button and Caps Lock warning for every password box.
document.querySelectorAll('.gate input[type=password]').forEach(input => {
  const toggle = el('button', { type: 'button', class: 'peek', 'aria-label': 'Show password', onclick: () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.textContent = show ? 'Hide' : 'Show';
    toggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    input.focus();
  } }, 'Show');
  const caps = el('small', { class: 'caps', hidden: true }, 'Caps Lock is on');
  const wrap = el('span', { class: 'secret' });
  input.replaceWith(wrap);
  wrap.append(input, toggle);
  wrap.after(caps);
  for (const type of ['keydown', 'keyup', 'click'])
    input.addEventListener(type, e => { caps.hidden = !e.getModifierState?.('CapsLock'); });
  input.addEventListener('blur', () => { caps.hidden = true; });
});

const hidePasswords = form => form.querySelectorAll('.peek').forEach(b => { if (b.textContent === 'Hide') b.click(); });

function passwordChecks(name, password, again) {
  const pw = password.value, user = name.value.trim().toLowerCase();
  return [[`At least ${MIN} characters`, pw.length >= MIN],
    ['Does not contain the username', !!pw && !!user && !pw.toLowerCase().includes(user)],
    ['Typed the same twice', !!pw && pw === again.value]];
}
function listChecks(id, checks) {
  $(id).replaceChildren(...checks.map(([text, ok]) => el('li', { class: ok ? 'ok' : '' },
    el('i', { 'aria-hidden': 'true' }, ok ? '✓' : '○'), text, el('span', { class: 'hidden' }, ok ? ' (done)' : ' (not yet)'))));
}

// Which form a visitor sees first. On a public address, newcomers sign up.
export function showGate({ setup_needed, signup }) {
  let known = false;
  try { known = localStorage.getItem('has-account') === 'yes'; } catch { /* storage may be off */ }
  $('setup-form').hidden = !setup_needed;
  $('signup-form').hidden = !signup || known;
  $('login-form').hidden = setup_needed || (signup && !known);
  document.querySelectorAll('.hosted').forEach(n => { n.hidden = !signup; });
  document.querySelectorAll('.local').forEach(n => { n.hidden = signup; });
}
const remember = () => { try { localStorage.setItem('has-account', 'yes'); } catch { /* not remembered */ } };

// ---- sign in -----------------------------------------------------------------------
export function initGate(done) {
  const login = $('login-form'), button = login.querySelector('.main');
  const mark = bad => ['name', 'password'].forEach(n => login.elements[n].setAttribute('aria-invalid', String(bad)));

  function lock(seconds) {
    const until = Date.now() + seconds * 1000;
    clearInterval(countdown);
    button.disabled = true;
    const tick = () => {
      const left = Math.ceil((until - Date.now()) / 1000);
      if (left > 0) { button.textContent = `Locked, try again in ${left} s`; return; }
      clearInterval(countdown);
      button.disabled = false;
      button.textContent = 'Sign in';
      showError(login, '');
      mark(false);
      login.elements.password.focus();
    };
    tick();
    countdown = setInterval(tick, 250);
  }

  login.addEventListener('submit', async e => {
    e.preventDefault();
    const { name, password } = login.elements;
    button.disabled = true;
    button.textContent = 'Checking…';
    try {
      await api('/api/login', { name: name.value, password: password.value });
      showError(login, ''); mark(false);
      hidePasswords(login);
      remember();
      login.reset();
      await done();
    } catch (err) {
      showError(login, err.retry_after ? 'Too many incorrect attempts. Signing in is paused, and the attempt was logged.' : err.message);
      if (err.retry_after || err.remaining) { mark(true); password.value = ''; }
      if (err.retry_after) { lock(err.retry_after); return; }
      password.focus();
    }
    button.disabled = false;
    button.textContent = 'Sign in';
  });
  login.addEventListener('input', () => mark(false));
  // The lock belongs to one username, so another person may still sign in.
  login.elements.name.addEventListener('input', () => {
    clearInterval(countdown);
    button.disabled = false;
    button.textContent = 'Sign in';
    showError(login, '');
  });

  // ---- first-time setup -------------------------------------------------------------
  const setup = $('setup-form'), f = setup.elements;
  const checks = () => ['admin', 'analyst'].flatMap(who =>
    [...passwordChecks(f[`${who}_name`], f[`${who}_password`], f[`${who}_again`]),
      ...(who === 'analyst' ? [['Different from the admin password', !!f.analyst_password.value && f.analyst_password.value !== f.admin_password.value]] : [])]
      .map(check => [who, ...check]));
  const refresh = () => {
    const all = checks();
    for (const who of ['admin', 'analyst']) listChecks(`${who}-checks`, all.filter(c => c[0] === who).map(c => c.slice(1)));
    return all.every(c => c[2]);
  };
  setup.addEventListener('input', () => { refresh(); showError(setup, ''); });
  refresh();
  setup.addEventListener('submit', async e => {
    e.preventDefault();
    if (!refresh()) { showError(setup, 'Some of the points above are still open.'); return; }
    const create = setup.querySelector('.main');
    create.disabled = true;
    try {
      const data = Object.fromEntries(['admin_name', 'admin_password', 'analyst_name', 'analyst_password'].map(k => [k, f[k].value]));
      await api('/api/setup', data);
      hidePasswords(setup);
      setup.reset();
      login.elements.name.value = data.admin_name;
      await done();
      login.elements.password.focus();
    } catch (err) { showError(setup, err.message); }
    create.disabled = false;
  });

  // ---- visitor sign-up on a public address ----------------------------------------------
  const signup = $('signup-form'), v = signup.elements;
  const refreshSignup = () => {
    const list = passwordChecks(v.name, v.password, v.again);
    listChecks('signup-checks', list);
    return list.every(c => c[1]);
  };
  refreshSignup();
  signup.addEventListener('input', () => { refreshSignup(); showError(signup, ''); });
  signup.addEventListener('submit', async e => {
    e.preventDefault();
    if (!refreshSignup()) { showError(signup, 'Some of the points above are still open.'); return; }
    const create = signup.querySelector('.main'), label = create.textContent;
    create.disabled = true;
    create.textContent = 'Creating…';
    try {
      await api('/api/signup', { name: v.name.value, password: v.password.value });
      hidePasswords(signup);
      signup.reset();
      remember();
      await done();
    } catch (err) { showError(signup, err.message); }
    create.disabled = false;
    create.textContent = label;
  });
  const swap = (from, to) => { from.hidden = true; to.hidden = false; to.elements.name.focus(); };
  $('to-signup').onclick = () => swap(login, signup);
  $('to-login').onclick = () => swap(signup, login);
}

// ---- the moving picture beside the sign-in form ---------------------------------------
const preview = new NetworkMap($('preview'));
preview.setHosts({
  '10.10.0.10': { name: 'Student portal', zone: 'server' }, '10.10.0.20': { name: 'Exam database', zone: 'server' },
  '10.10.0.40': { name: 'File server', zone: 'server' }, '10.10.1.11': { name: 'Lab PC', zone: 'pc' } });
const bad = '203.0.113.66';
preview.nodeOf(bad);
setInterval(() => {
  if (!$('preview').offsetParent || document.hidden) return;
  const pick = list => list[Math.floor(Math.random() * list.length)];
  const targets = ['10.10.0.10', '10.10.0.20', '10.10.0.40'];
  preview.setBlocks([{ src: bad, left: null }], []);
  preview.addFlows([[pick(['198.51.100.21', '10.10.1.11']), pick(targets), 443, 'OK', 'passed'],
    [bad, '10.10.0.20', 22, 'AUTH_FAIL', 'blocked']], 450);
}, 500);
