// ui/toast.js — korte meldingen onderaan (boven de onderbalk op gsm), aangekondigd aan schermlezers.
import { h } from '../core/dom.js';

export function toast(tekst, soort = '', ms = 3800) {
  const doos = document.getElementById('toasts');
  if (!doos) return;
  const t = h('.toast', { class: soort, role: soort === 'err' ? 'alert' : 'status' }, tekst);
  doos.append(t);
  while (doos.children.length > 4) doos.firstChild.remove();
  setTimeout(() => { t.classList.add('weg'); setTimeout(() => t.remove(), 400); }, ms);
}
export const ok = t => toast(t, 'ok');
export const fout = t => toast(t, 'err', 6000);
