// Guided demo: presents the project step by step, for a class or a first visit.
import { $ } from '/common.js';

let steps = [], at = -1, actions = null;

const ALL = [
  { title: 'A normal day', text: 'Blue dots are ordinary connections from students and staff. Nothing should be flagged, not even the user who mistypes a password twice.',
    run: a => a.play('normal', 'ips', 10) },
  { title: 'An attack nobody stops', text: 'An outsider tries one port after another. Blocking is off, so an alert appears, but watch "attack connections let through" keep climbing.',
    run: a => a.play('port_scan', 'ids', 5) },
  { title: 'The same attack, with blocking', text: 'Now the firewall reacts. The source turns red and its connections break at the wall. The panel on the right shows the evidence for the decision.',
    run: a => a.play('port_scan', 'ips', 5) },
  { title: 'A flood from forged addresses', text: 'Hundreds of fake sources attack the student portal. Blocking them one by one is useless, so the service is shielded and only known visitors get in.',
    run: a => a.play('syn_flood', 'ips', 5) },
  { title: 'A trap for patient attackers', text: 'This attacker knocks once a minute, too slowly for any counter. But one server is a decoy that no honest user ever visits, so a single touch gives the attacker away.',
    run: a => a.play('decoy', 'ips', 40) },
  { title: 'How good is it, honestly?', text: 'Every traffic set is compared with the truth. One set was built to beat the default rules, so you can see a missed attack and a false alarm.',
    run: a => a.open('evaluation') },
  { title: 'Can someone hide the evidence?', text: 'One line in a copy of the log has just been changed. The check names the exact line. The real log was not touched.',
    admin: true, run: a => a.tamper() },
  { title: 'Your turn', text: 'Ask the audience to design an attack and guess whether it will be caught. A slow enough one escapes, and the result explains why.',
    run: a => a.open('lab') },
];

async function show(index) {
  at = index;
  const step = steps[at];
  $('tour-count').textContent = `Step ${at + 1} of ${steps.length}`;
  $('tour-title').textContent = step.title;
  $('tour-text').textContent = step.text;
  $('tour-back').disabled = at === 0;
  $('tour-next').textContent = at === steps.length - 1 ? 'Finish' : 'Next';
  await step.run(actions);
}

export function initTour(isAdmin, given, guarded) {
  steps = ALL.filter(s => !s.admin || isAdmin);
  actions = given;
  const toggle = on => { $('tour').hidden = !on; document.body.classList.toggle('touring', on); dispatchEvent(new Event('resize')); };
  $('tour-start').onclick = guarded(async () => { toggle(true); await show(0); });
  $('tour-back').onclick = guarded(() => show(at - 1));
  $('tour-next').onclick = guarded(async () => { if (at === steps.length - 1) toggle(false); else await show(at + 1); });
  $('tour-end').onclick = () => toggle(false);
}
