// Small helpers shared by every page.
export const $ = id => document.getElementById(id);

// Text is always set with textContent, so data can never become markup.
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (k === 'class') node.className = v;
    else if (k in node && k !== 'list') node[k] = v;
    else node.setAttribute(k, v);
  }
  node.append(...children.filter(c => c !== null && c !== undefined));
  return node;
}

let onSignedOut = () => {};
export const whenSignedOut = fn => { onSignedOut = fn; };

export async function api(path, body, raw) {
  let res;
  try {
    res = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'X-NIDPS': '1' }, body: raw ? body : JSON.stringify(body) });
  } catch { throw new Error('The simulator is not responding. Is its window still open?'); }
  const data = await res.json();
  if (!res.ok) {
    if (res.status === 401) onSignedOut();
    throw Object.assign(new Error(data.error), data, { status: res.status });
  }
  return data;
}

let toastTimer = null;
export function toast(text) {
  $('toast').textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('toast').textContent = ''; }, 6000);
}
export const guarded = fn => async (...args) => { try { await fn(...args); } catch (e) { toast(e.message); } };
export const hms = time => time.slice(11, 19);
export const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// ---- light and dark -----------------------------------------------------------
export const isDark = () => document.documentElement.dataset.theme === 'dark';
const themeListeners = [];
export const onTheme = fn => { themeListeners.push(fn); fn(); };
function setTheme(name) {
  document.documentElement.dataset.theme = name;
  $('theme').textContent = name === 'dark' ? 'Light mode' : 'Dark mode';
  themeListeners.forEach(fn => fn());
}
let saved = null;
try { saved = localStorage.getItem('theme'); } catch { /* storage may be off */ }
setTheme(saved === 'dark' ? 'dark' : 'light');
$('theme').onclick = () => {
  setTheme(isDark() ? 'light' : 'dark');
  try { localStorage.setItem('theme', isDark() ? 'dark' : 'light'); } catch { /* not remembered */ }
};
