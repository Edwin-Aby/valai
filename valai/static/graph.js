const NS = 'http://www.w3.org/2000/svg';
const el = (name, attrs, parent, text) => {
  const e = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  parent?.append(e);
  return e;
};

/** Draw one operator: sites on an outer ellipse, shared fingerprints inside, a line for each piece of evidence.
 *  chain: steps between two sites, drawn thicker. */
export function drawOperator(box, sites, links, nameOf, chain = []) {
  const W = 1000, H = Math.max(420, 200 + Math.ceil(sites.length / 2) * 52), cx = W / 2, cy = H / 2;
  const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, class: 'graph', role: 'img', 'aria-label': `${sites.length} sites joined by ${links.length} shared identifiers. The same facts are in the tables below.` });
  const at = new Map();
  // Two columns keep long host names readable; bowed slightly so lines do not overlap.
  sites.forEach((s, i) => {
    const left = i % 2 === 0, rows = Math.ceil(sites.length / 2), row = Math.floor(i / 2), t = rows === 1 ? .5 : row / (rows - 1);
    at.set(s.id, { x: cx + (left ? -1 : 1) * (225 + 45 * Math.sin(Math.PI * t)), y: 60 + t * (H - 120), left });
  });
  const strong = links.filter(l => l.strength === 'strong'), rest = links.filter(l => l.strength !== 'strong').slice(0, 4);
  const hubs = [...strong.slice(0, 10), ...rest];
  hubs.forEach((l, i) => { l.x = cx + (hubs.length > 3 ? (i % 2 ? 46 : -46) : 0); l.y = hubs.length === 1 ? cy : 85 + i * (H - 170) / (hubs.length - 1); });
  for (const l of hubs) for (const id of l.sites) {
    const p = at.get(id);
    if (!p) continue;
    const solid = l.strength === 'strong', used = chain.some(s => (s.a === id || s.b === id) && s.shared[0]?.type === l.type && s.shared[0].value === l.value);
    el('line', { x1: l.x, y1: l.y, x2: p.x, y2: p.y, stroke: used ? '#17324d' : solid ? '#c58a12' : '#9fb0c0', 'stroke-width': used ? 5 : solid ? 1.6 : 1, 'stroke-dasharray': solid ? '' : '4 4', opacity: used ? 1 : .75, ...(used && { class: 'used' }) }, svg);
  }
  for (const s of sites) {
    const p = at.get(s.id), a = el('a', { href: `#/sites/${s.id}` }, svg);
    el('circle', { cx: p.x, cy: p.y, r: 8, fill: '#a61b2b' }, a);
    el('text', { x: p.x + (p.left ? -14 : 14), y: p.y + 4, 'text-anchor': p.left ? 'end' : 'start' }, a, s.host.length > 34 ? s.host.slice(0, 33) + '…' : s.host);
  }
  for (const l of hubs) {
    const g = el('g', {}, svg), colour = l.strength === 'strong' ? '#ffc85c' : '#c9d4de';
    el('circle', { cx: l.x, cy: l.y, r: 13, fill: colour, stroke: '#17324d', 'stroke-width': 1.5 }, g);
    el('text', { x: l.x, y: l.y + 4, 'text-anchor': 'middle', 'font-weight': 700 }, g, l.sites.length);
    const label = document.createElement('textarea');
    label.innerHTML = nameOf(l.type);
    const t = el('text', { x: l.x, y: l.y + 30, 'text-anchor': 'middle', 'font-weight': 600, stroke: '#fbfcfd', 'stroke-width': 4, 'paint-order': 'stroke' }, g, label.value);
    el('title', {}, t, l.value);
  }
  box.replaceChildren(svg);
}
