import { drawOperator } from './graph.js';

const app = document.getElementById('app');
const dialog = document.getElementById('dialog');
let me = null, status = { job: null, waiting: [], steps: [], alerts: 0 }, lastStep = 0, steps = [], timer, viewToken = 0;

// Every value from the server passes through esc() before it reaches the page: complaint and site text is untrusted.
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const tag = (text, cls = text) => `<span class="tag ${esc(cls)}">${esc(text)}</span>`;
const when = t => t ? new Date(t).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' }) : 'Not recorded';
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const nice = s => esc(String(s).replaceAll('_', ' ').replace(/^./, c => c.toUpperCase()));
const NAMES = { merchant_key: 'Payment merchant key', upi: 'UPI ID', bank_account: 'Bank account', crypto: 'Crypto wallet', chat_widget: 'Chat widget account',
  backend: 'Backend project', bot_token: 'Telegram bot', analytics: 'Analytics ID', ad_pixel: 'Ad pixel', contact: 'Contact', template: 'Page structure',
  favicon: 'Site icon', ip: 'IP address', nameservers: 'Nameservers', certificate: 'TLS certificate' };
const fpName = t => esc(NAMES[t] || t);

async function api(path, options = {}) {
  const init = { method: options.method || 'GET', headers: { 'X-VALAI': '1' } };
  if (options.body instanceof FormData) init.body = options.body;
  else if (options.body !== undefined) { init.body = JSON.stringify(options.body); init.headers['Content-Type'] = 'application/json'; }
  let r;
  try { r = await fetch('/api' + path, init); } catch { throw new Error('VALAI is not responding. Check that it is still running.'); }
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && me && path !== '/login') { me = null; clearTimeout(timer); start(); }
  if (!r.ok) throw new Error(typeof data.detail === 'string' ? data.detail : data.detail?.[0] ? friendly(data.detail[0]) : `Request failed (${r.status})`);
  return data;
}
function friendly(e) {
  const field = e.loc?.at(-1);
  if (field === 'password' || field === 'new') return 'Use a password of at least 10 characters.';
  if (field === 'username') return 'Use 3 to 40 letters, digits, dots, hyphens or underscores for the username.';
  return `${field}: ${e.msg}`;
}
const post = (path, body = {}) => api(path, { method: 'POST', body });

let toastTimer;
function toast(text, bad = false) {
  const t = document.getElementById('toast');
  t.textContent = text; t.className = bad ? 'on bad' : 'on';
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.className = ''; }, bad ? 8000 : 4000);
}
/** Run an action from a button: block double clicks and show any error. */
async function act(button, work, done) {
  if (button) button.disabled = true;
  try { const r = await work(); if (done) toast(typeof done === 'function' ? done(r) : done); return r ?? true; }
  catch (e) { toast(e.message, true); return null; }
  finally { if (button?.isConnected) button.disabled = false; }
}
/** Show a form in the dialog; resolves with its values, or null when cancelled. */
function ask(title, body, ok) {
  dialog.innerHTML = `<form method="dialog"><h2>${esc(title)}</h2>${body}<div class="actions"><button type="button" data-close>Cancel</button><button class="primary" value="ok">${esc(ok)}</button></div></form>`;
  dialog.querySelector('[data-close]').onclick = () => dialog.close(); // not a submit button, or Enter would cancel
  dialog.returnValue = ''; dialog.showModal();
  return new Promise(resolve => {
    dialog.onclose = () => resolve(dialog.returnValue === 'ok' ? Object.fromEntries(new FormData(dialog.querySelector('form'))) : null);
  });
}

const PAGES = { overview: ['Overview', overview], complaints: ['Complaints', complaints], sites: ['Sites', sites], operators: ['Operators', operators],
  accounts: ['Accounts named', accounts], notices: ['Notices', notices], newsites: ['New sites', newSites], alerts: ['Alerts', alerts], evidence: ['Evidence log', evidence], settings: ['Settings', settings] };
const NAV = { Case: ['overview', 'complaints', 'sites', 'operators', 'accounts', 'notices'], Watch: ['newsites', 'alerts'], System: ['evidence', 'settings'] };

async function start() {
  let info;
  try { info = await api('/me'); } catch (e) { app.innerHTML = `<div class="login"><div class="card"><h1>VALAI</h1><p class="error">${esc(e.message)}</p><button id="retry">Try again</button></div></div>`; app.querySelector('#retry').onclick = start; return; }
  if (!info.user) return login(info.setup);
  me = { ...info.user, demo: info.demo };
  lastStep = 0; steps = [];
  app.innerHTML = `<div class="shell"><header class="side"><div class="brand">VALAI<small lang="ta">வலை</small></div>
    <nav aria-label="Main">${Object.entries(NAV).map(([group, keys]) => `<h2>${group}</h2>${keys.map(k => `<a href="#/${k}" data-page="${k}">${PAGES[k][0]}${k === 'alerts' ? '<span class="count" id="alert-count" hidden></span>' : ''}</a>`).join('')}`).join('')}</nav>
    <div class="who"><div>${esc(me.username)}<br>${me.role === 'admin' ? 'Administrator' : 'Officer'}</div><button class="small" id="out">Sign out</button></div></header><main id="view" tabindex="-1"></main></div>`;
  document.getElementById('out').onclick = async () => { clearTimeout(timer); try { await post('/logout'); } catch { /* the session ends by itself */ } me = null; location.hash = ''; start(); };
  await poll();
  route();
}

function login(setup) {
  clearTimeout(timer);
  app.innerHTML = `<div class="login"><form class="card"><h1>VALAI</h1><p class="soft">${setup ? 'Create the administrator account for this computer. There is no default password.' : 'Sign in to continue.'}</p>
    <label class="field">Username<input name="username" autocomplete="username" required autofocus></label>
    <label class="field">Password<input name="password" type="password" autocomplete="${setup ? 'new-password' : 'current-password'}" ${setup ? 'minlength="10"' : ''} required></label>
    ${setup ? '<p class="soft">At least 10 characters.</p>' : ''}<p class="error" role="alert" hidden></p><button class="primary">${setup ? 'Create account' : 'Sign in'}</button></form></div>`;
  const form = app.querySelector('form'), error = form.querySelector('.error');
  form.onsubmit = async e => {
    e.preventDefault(); error.hidden = true;
    const button = form.querySelector('button'); button.disabled = true;
    try { await post(setup ? '/setup' : '/login', Object.fromEntries(new FormData(form))); await start(); }
    catch (err) { error.textContent = err.message; error.hidden = false; button.disabled = false; }
  };
}

/** True while the page holds typed text or ticks that a refresh would throw away. */
const unsaved = () => [...document.querySelectorAll('main input, main textarea')].some(x => x.value !== x.defaultValue || x.checked !== x.defaultChecked);

async function poll() {
  clearTimeout(timer);
  const wasBusy = !!status.job || status.waiting.length > 0;
  try {
    status = await api(`/status?after=${lastStep}`);
    if (status.steps.length) { lastStep = status.steps[0].id; steps = [...status.steps, ...steps].slice(0, 120); }
    const c = document.getElementById('alert-count');
    if (c) { c.textContent = status.alerts; c.hidden = !status.alerts; }
    showJob();
    // When background work ends, reload the page being viewed so its numbers are current.
    if (wasBusy && !status.job && !status.waiting.length && !dialog.open && !unsaved()) route(true);
  } catch { /* the next poll or action reports the problem */ }
  if (me) timer = setTimeout(poll, status.job || status.waiting.length ? 1000 : 3500);
}
function showJob() {
  const box = document.getElementById('job');
  if (box) {
    const j = status.job, busy = j || status.waiting.length;
    box.hidden = !busy;
    if (busy) box.innerHTML = `<h2>${esc(j ? j.title : status.waiting[0])}</h2><progress max="${j?.total || 1}" ${j?.total ? `value="${j.done}"` : ''} aria-label="Progress"></progress><p class="soft">${j?.total ? `${j.done} of ${plural(j.total, 'site')} visited` : 'Working'}${status.waiting.length ? `. ${plural(status.waiting.length, 'job')} waiting` : ''}</p>`;
  }
  const list = document.getElementById('steps');
  if (list) list.innerHTML = steps.map(s => `<li><b>${esc(s.agent)}</b><span>${s.host ? `<a href="#/sites/${s.site_id}">${esc(s.host)}</a>: ` : ''}${esc(s.message)}</span></li>`).join('') || '<li class="soft">Nothing yet.</li>';
}

async function route(quiet = false) {
  if (!me) return;
  const [page, id, ...more] = location.hash.replace(/^#\/?/, '').split('/');
  const key = PAGES[page] ? page : 'overview';
  document.querySelectorAll('.side nav a').forEach(a => a.toggleAttribute('aria-current', a.dataset.page === key));
  const nav = document.querySelector('.side nav'), here = nav.querySelector('[aria-current]');
  nav.scrollLeft = here.offsetLeft - (nav.clientWidth - here.offsetWidth) / 2; // on a phone the menu is one row that slides
  document.title = `${PAGES[key][0]} · VALAI`;
  const view = document.getElementById('view'), token = ++viewToken;
  if (!quiet) { view.innerHTML = '<p class="soft">Loading…</p>'; window.scrollTo(0, 0); }
  // Pages draw into a detached element, so a slow answer never overwrites a page opened later.
  const page_ = document.createElement('div');
  try { await (key === 'sites' && id ? site(page_, Number(id)) : PAGES[key][1](page_, id, more)); }
  catch (e) { page_.innerHTML = `<div class="card"><h2>This page could not be loaded</h2><p class="error">${esc(e.message)}</p><button id="again">Try again</button></div>`; page_.querySelector('#again').onclick = () => route(); }
  if (token !== viewToken || !me) return;
  view.replaceChildren(page_);
  showJob();
  if (!quiet) view.focus({ preventScroll: true });
}
const reload = () => route(true);
const head = (title, text, actions = '') => `<div class="head"><div><h1>${esc(title)}</h1><p>${esc(text)}</p></div><div class="actions">${actions}</div></div>`;
const job = '<section class="card job" id="job" hidden></section>';

function importer(root) {
  const input = root.querySelector('#file');
  if (input) input.onchange = async () => {
    if (!input.files[0]) return;
    const body = new FormData(); body.append('file', input.files[0]); input.value = '';
    if (await act(root.querySelector('#upload'), () => api('/complaints/import', { method: 'POST', body }), r => `${plural(r.added, 'complaint')} added, ${plural(r.indicators, 'indicator')} found${r.skipped ? `. ${r.skipped} already known` : ''}.`)) { await poll(); reload(); }
  };
  root.querySelector('#upload')?.addEventListener('click', () => input.click());
  root.querySelector('#demo')?.addEventListener('click', async e => { if (await act(e.target, () => post('/demo/sheet'), r => `${plural(r.added, 'complaint')} added.`)) { await poll(); reload(); } });
}
const importButtons = primary => `<input type="file" id="file" accept=".xlsx,.csv" hidden aria-label="Complaint sheet"><button id="upload" class="${primary && !me.demo ? 'primary' : ''}">Import NCRP sheet</button>`;

/** The decisions waiting for a person, most useful first. */
function nextSteps(d) {
  const open = d.operators.filter(o => !o.confirmed_at), needs = n => n === 1 ? 'needs' : 'need';
  const todo = [
    [d.unclear, 'complaints', `${plural(d.unclear, 'website name')} in the complaints ${needs(d.unclear)} an officer`],
    [d.unread, 'alerts', `${plural(d.unread, 'alert')} to read`],
    [d.pending, 'sites', `${plural(d.pending, 'site')} to review`],
    [open.length, `operators/${open[0]?.id}`, `${plural(open.length, 'operator')} to confirm`],
    [d.drafts, 'notices', `${plural(d.drafts, 'draft notice')} ${needs(d.drafts)} an administrator`]].filter(([n]) => n);
  return `<section class="card"><h2>What needs you</h2>${todo.length ? `<ul class="next">${todo.map(([, to, text]) => `<li><a href="#/${to}">${text}</a></li>`).join('')}</ul>` : '<p class="soft">Nothing is waiting for a decision.</p>'}</section>`;
}

async function overview(root) {
  const d = await api('/overview');
  if (!d.complaints && !d.sites) {
    root.innerHTML = `${head('Overview', 'From scam websites to scam operators.')}${job}<section class="card empty"><h2>Start with a complaint sheet</h2><p>VALAI reads the sheet, visits each website it names in a sealed browser, and shows which sites belong to the same operator.</p><div class="actions">${me.demo ? '<button class="primary" id="demo">Load 50 demo complaints</button>' : ''}${importButtons(true)}</div></section>`;
    return importer(root);
  }
  const max = Math.max(1, ...Object.values(d.levels));
  root.innerHTML = `${head('Overview', 'From scam websites to scam operators.', `${importButtons()}<button id="watch">Look for new sites</button>`)}${job}
    <section class="card"><div class="answer"><div><strong>${d.complaints}</strong>complaints</div><div><strong>${d.linked}</strong>linked scam sites</div><div><strong>${d.operators.length}</strong>${d.operators.length === 1 ? 'operator' : 'operators'}</div>${d.linked ? `<div><strong>${d.notices_planned}</strong>notices needed instead of ${d.linked}</div>` : ''}</div></section>
    ${nextSteps(d)}
    <div class="grid"><section class="card"><h2>Operators</h2>${d.operators.length ? `<div class="scroll"><table><thead><tr><th>Operator<th class="num">Sites<th class="num">Complaints<th class="num">Notices<th>Status</thead><tbody>${d.operators.map(o => `<tr><td><a href="#/operators/${o.id}">Operator ${esc(o.label)}</a><td class="num">${o.size}<td class="num">${o.complaints}<td class="num">${o.plan.steps.length}<td>${tag(o.confirmed_at ? 'Confirmed' : 'Pending')}</tr>`).join('')}</tbody></table></div>` : '<p class="soft">No two sites share a strong fingerprint yet.</p>'}</section>
    <section class="card"><h2>Sites by risk level</h2>${Object.entries(d.levels).map(([k, n]) => `<div class="bar"><span>${k}</span><i class="${n ? k : ''}" data-w="${Math.round(100 * n / max)}"></i><span>${n}</span></div>`).join('')}<p class="soft">${d.captured} captured, ${d.failed} could not be opened.</p></section></div>
    <div class="grid"><section class="card"><h2>Agent activity</h2><ul class="steps" id="steps"></ul></section>
    <section class="card"><h2>Latest alerts</h2>${d.alerts.map(a => `<p><b>${esc(a.title)}</b><br><span class="soft">${when(a.at)}</span></p>`).join('') || '<p class="soft">No alerts. New sites by known operators and changes on monitored sites appear here.</p>'}
    <p class="soft">${d.ai ? `Local AI: ${esc(d.ai)}` : 'Local AI is not running. Rules and patterns are doing all the work.'}</p></section></div>
    ${me.demo ? '<section class="card"><h2>Demo controls</h2><p class="soft">These change the synthetic sites, so you can watch VALAI react.</p><div class="actions"><button id="launch">Put a new Operator A site online</button><button id="rotate">Change a payment ID on an Operator B site</button><button id="messy">Add 4 messy complaints</button></div></section><section class="card scroll" id="accuracy"><h2>Linking accuracy</h2><p class="soft">Runs the linking code on small invented cases where the right answer is known. Your data is not used or changed.</p><button id="measure">Measure linking accuracy</button></section>' : ''}`;
  root.querySelectorAll('[data-w]').forEach(i => { i.style.width = i.dataset.w + '%'; });
  importer(root);
  const run = (id, path, text) => root.querySelector(id)?.addEventListener('click', async e => { if (await act(e.target, () => post(path), text)) poll(); });
  run('#watch', '/jobs/watch', 'Looking for new sites by known operators.');
  run('#messy', '/demo/messy', r => `${plural(r.added, 'complaint')} added. Open Complaints to settle the unclear names.`);
  run('#launch', '/demo/launch', r => `${r.host} is online. VALAI is now checking the certificate feed.`);
  run('#rotate', '/demo/rotate', r => `${r.host} changed. VALAI is re-checking it.`);
  root.querySelector('#measure')?.addEventListener('click', async e => { const r = await act(e.target, () => api('/demo/accuracy')); if (r) showAccuracy(root.querySelector('#accuracy'), r); });
}

function showAccuracy(box, r) {
  const result = c => [c.wrong ? tag('Wrong link', 'Critical') : '', c.missed ? tag('Missed link', 'Medium') : '', c.wrong || c.missed ? '' : tag('Correct', 'Low')].join(' ');
  box.innerHTML = `<h2>Linking accuracy</h2><div class="answer"><div><strong>${r.total.right}</strong>right links</div><div><strong>${r.total.wrong}</strong>wrong links</div><div><strong>${r.total.missed}</strong>missed links</div></div>
    <p></p><p>Of the links VALAI made, <b>${r.correct_percent}%</b> were correct. Of the links it should have made, it found <b>${r.found_percent}%</b>. A link is one pair of sites.</p>
    <p class="soft">Many cases are hard on purpose, so use these numbers to compare versions of VALAI. They do not show its accuracy on real complaints.</p>
    <table><thead><tr><th>Invented case<th>Result<th class="num">Right<th class="num">Wrong<th class="num">Missed</thead><tbody>${r.cases.map(c => `<tr><td>${esc(c.title)}<br><span class="soft">${esc(c.why)}${c.suggested ? `. ${c.suggested} of the missed links shown to the officer as possible links` : ''}</span><td>${result(c)}<td class="num">${c.right}<td class="num">${c.wrong}<td class="num">${c.missed}</tr>`).join('')}</tbody></table>`;
}

/** Names written as several words, or in Tamil letters. VALAI visits nothing until an officer says which site is meant. */
function unclearSection(items) {
  if (!items.length) return '';
  return `<section class="card"><h2>Which website is meant?</h2><p class="soft">These names could be read in more than one way, so VALAI has not visited them. Check the wording, correct the address if needed, then confirm it.</p>${items.map((u, n) => `<form class="flag" data-unclear="${n}"><b class="w">?</b><div class="wrap">“${esc(u.context)}”<br><span class="soft">${esc(u.refs)}${u.known ? '. A reported site has almost the same name.' : ''}</span><label class="field">Website address<input name="url" required maxlength="2000" autocomplete="off" spellcheck="false" value="${esc(u.known || (/^[\x20-\x7e]+$/.test(u.value) ? u.value : ''))}"></label></div><div class="actions"><button class="small primary">Use this address</button><button class="small" type="button" data-none>Not a website</button></div></form>`).join('')}</section>`;
}
function bindUnclear(root, items) {
  root.querySelectorAll('[data-unclear]').forEach(form => {
    const { value } = items[form.dataset.unclear];
    const settle = async (button, url, text) => { if (await act(button, () => post('/unclear', { value, url }), text)) { await poll(); reload(); } };
    form.onsubmit = e => { e.preventDefault(); settle(form.querySelector('.primary'), form.elements.url.value, 'Website recorded.'); };
    form.querySelector('[data-none]').onclick = e => settle(e.target, null, 'Recorded as not a website.');
  });
}

async function complaints(root) {
  const [list, unclear] = await Promise.all([api('/complaints'), api('/unclear')]);
  if (!list.length) { root.innerHTML = head('Complaints', '') + job + `<section class="card empty"><h2>No complaints yet</h2><p>Import the daily NCRP sheet as XLSX or CSV.</p><div class="actions">${me.demo ? '<button class="primary" id="demo">Load 50 demo complaints</button>' : ''}${importButtons(true)}</div></section>`; return importer(root); }
  root.innerHTML = `${head('Complaints', 'Every indicator keeps a link to the sheet row it came from.', importButtons())}${job}${unclearSection(unclear)}<div class="filters"><input type="search" id="q" placeholder="Search complaints" aria-label="Search complaints"></div>
    <section class="card scroll"><table><thead><tr><th>Complaint<th>What was reported<th>Indicators found</thead><tbody></tbody></table><p id="more" class="soft"></p></section>`;
  importer(root); bindUnclear(root, unclear);
  const draw = () => {
    const q = root.querySelector('#q').value.toLowerCase();
    const hits = list.filter(c => !q || `${c.ref} ${c.district} ${c.narrative} ${c.indicators.map(i => i.value).join(' ')}`.toLowerCase().includes(q));
    root.querySelector('tbody').innerHTML = hits.slice(0, 200).map(c => `<tr><td><b>${esc(c.ref)}</b><br><span class="soft">${esc([c.date, c.district].filter(Boolean).join(', '))}<br>${esc(c.filename)}, row ${c.row}</span><td class="wrap">${esc(c.narrative).replaceAll('\n', '<br>')}<td class="wrap">${c.indicators.map(i => `<div title="${esc(i.context)}"><span class="soft">${nice(i.type)}</span> ${i.site_id ? `<a href="#/sites/${i.site_id}">${esc(i.value)}</a>` : esc(i.value)}${i.method === 'local AI' ? ' ' + tag('Local AI', '') : i.method === 'officer' ? ' ' + tag('Officer', '') : ''}</div>`).join('') || '<span class="soft">None</span>'}</tr>`).join('') || '<tr><td colspan="3" class="soft">No complaint matches that search.</tr>';
    root.querySelector('#more').textContent = hits.length > 200 ? `Showing the first 200 of ${hits.length}. Search to narrow the list.` : '';
  };
  root.querySelector('#q').oninput = draw; draw();
}

async function sites(root) {
  const list = await api('/sites');
  root.innerHTML = `${head('Sites', 'Scores and categories are suggestions until an officer decides.', '<button id="add">Add a website</button><button id="csv">Export CSV</button><button id="xlsx" class="primary">Export XLSX</button>')}${job}
    <div class="filters"><input type="search" id="q" placeholder="Search sites" aria-label="Search sites"><select id="level" aria-label="Risk level"><option value="">All risk levels</option>${['Critical', 'High', 'Medium', 'Low', 'Unrated'].map(x => `<option>${x}</option>`).join('')}</select><select id="ver" aria-label="Verification"><option value="">All decisions</option><option>Pending</option><option>Confirmed</option><option>Rejected</option></select></div>
    <section class="card scroll"><table><thead><tr><th>Site<th>Risk<th>Suggested type<th>Operator<th class="num">Complaints<th>Intelligence<th>Officer</thead><tbody></tbody></table></section>`;
  const val = id => root.querySelector(id).value;
  const draw = () => {
    const q = val('#q').toLowerCase();
    root.querySelector('tbody').innerHTML = list.filter(s => (!q || `${s.host} ${s.category}`.toLowerCase().includes(q)) && (!val('#level') || s.level === val('#level')) && (!val('#ver') || s.verification === val('#ver')))
      .map(s => `<tr><td class="wrap"><a href="#/sites/${s.id}">${esc(s.host)}</a>${s.captured ? '' : `<br><span class="soft">${esc(s.outcome)}</span>`}<td>${s.level ? `${tag(s.level)} ${s.level === 'Unrated' ? '' : s.risk + '%'}` : ''}<td>${esc(s.category)}<td>${s.operator ? `<a href="#/operators/${s.operator_id}">${esc(s.operator)}</a>` : ''}<td class="num">${s.complaints}<td>${esc(s.status)}<td>${s.state === 'trusted' ? 'Trusted list' : tag(s.verification)}</tr>`).join('') || `<tr><td colspan="7" class="soft">${list.length ? 'No site matches these filters.' : 'No sites yet. Import a complaint sheet or add a website.'}</tr>`;
  };
  root.querySelectorAll('.filters > *').forEach(x => { x.oninput = draw; }); draw();
  root.querySelector('#csv').onclick = e => download(e.target, '/export/csv');
  root.querySelector('#xlsx').onclick = e => download(e.target, '/export/xlsx');
  root.querySelector('#add').onclick = async e => {
    const v = await ask('Add a website', '<label class="field">Web address<input name="url" required placeholder="https://"></label><p class="soft">VALAI opens it in a sealed browser. It never signs in, pays or submits a form.</p>', 'Add and visit');
    const r = v && await act(e.target, () => post('/sites', v), 'Website added.');
    if (r) { location.hash = `#/sites/${r.id}`; poll(); }
  };
}

async function download(button, path) {
  await act(button, async () => {
    const r = await fetch('/api' + path);
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || 'The file could not be made.');
    const a = document.createElement('a'); a.href = URL.createObjectURL(await r.blob());
    a.download = /filename="([^"]+)"/.exec(r.headers.get('content-disposition') || '')?.[1] || 'valai';
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  }, 'File saved to your downloads.');
}

const list = (v, none = 'Not available') => Array.isArray(v) ? (v.length ? esc(v.join(', ')) : `<span class="soft">${none}</span>`) : v || v === 0 ? esc(v) : `<span class="soft">${none}</span>`;
const facts = pairs => `<dl class="facts">${pairs.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;

async function site(root, id) {
  const s = await api('/sites/' + id), a = s.assessment, i = s.intel, first = s.pages[0];
  if (!a) { root.innerHTML = `${head(s.host, s.outcome)}${job}<section class="card"><p>This site has not been visited yet. The page fills in when the patrol reaches it.</p></section>`; return; }
  const hits = a.flags.filter(f => f.state === 'hit').sort((x, y) => y.weight - x.weight), unknown = a.flags.filter(f => f.state === 'unknown'), canReview = s.state !== 'trusted';
  const yesNo = v => v ? 'Yes' : 'No', p = a.payment, tls = i.tls;
  root.innerHTML = `${head(s.host, `${s.outcome}. ${s.status}. ${s.origin === 'complaint' ? plural(s.complaints, 'complaint') : s.origin === 'referral' ? `Found through ${s.origin_detail}` : s.origin === 'watch' ? `Found by the watch: ${s.origin_detail}` : 'Added by an officer'}.`, canReview ? `<button id="recheck">Visit again</button><button id="mon">${s.monitored ? 'Stop monitoring' : 'Monitor'}</button>` : '')}${job}
  <div class="two"><div>
    <section class="card"><div class="answer"><div><span class="score">${a.level === 'Unrated' ? '–' : a.risk + '%'}</span></div><div>${tag(a.level)}<br>risk score</div><div><strong>${a.flag_count}</strong>of ${a.applicable} red flags apply</div><div><strong>${a.flag_percent}%</strong>red-flag percentage</div></div>
      <h3>${esc(a.category.label)}</h3><p>${esc(a.category.fraud_type)}. Confidence ${a.category.confidence}%. ${esc(a.category.why)}.</p>${a.category.ai ? `<p>Local AI suggests <b>${esc(a.category.ai.label)}</b>: ${esc(a.category.ai.reason)}</p>` : ''}
      ${s.operator ? `<p>Linked to <a href="#/operators/${s.operator_id}">Operator ${esc(s.operator)}</a>. <a href="#/operators/${s.operator_id}/${s.id}">See why</a></p>` : ''}</section>
    <section class="card"><h2>Why it scored this way</h2><p class="soft">Each flag closes its weight's share of the gap to 100%. Reject a flag that is wrong and the score updates.</p>
      ${hits.map(f => `<div class="flag ${f.review === 'rejected' ? 'off' : ''}"><b class="w">${f.weight}</b><div><div class="t"><b>${esc(f.label)}</b></div><div class="wrap">${esc(f.reason)}</div></div>${canReview ? `<div class="actions">${f.review ? `<span>${tag(f.review === 'confirmed' ? 'Confirmed' : 'Rejected')}</span><button class="small" data-flag="${f.id}" data-d="clear">Undo</button>` : `<button class="small" data-flag="${f.id}" data-d="confirmed" aria-label="Confirm: ${esc(f.label)}">Confirm</button><button class="small" data-flag="${f.id}" data-d="rejected" aria-label="Reject: ${esc(f.label)}">Reject</button>`}</div>` : ''}</div>`).join('') || '<p>No red flags were found.</p>'}
      ${unknown.length ? `<details><summary>${plural(unknown.length, 'check')} could not be made</summary><p class="soft">${unknown.map(f => esc(f.label)).join('; ')}. These do not count for or against the site.</p></details>` : ''}</section>
    <section class="card"><h2>Captured pages</h2>${s.pages.some(x => x.screenshot) ? `<div class="shots">${s.pages.filter(x => x.screenshot).map(x => `<div><a href="/api/evidence/${x.screenshot}" target="_blank" rel="noopener"><img class="shot" src="/api/evidence/${x.screenshot}" alt="Screenshot of ${esc(x.final_url)}" loading="lazy"></a><div class="wrap">${esc(x.final_url)}</div><div class="soft">HTTP ${esc(x.status)}, ${when(x.at)}</div><div class="mono soft" title="SHA-256 of the screenshot">${x.screenshot}</div><a href="/api/evidence/${x.html}">Page code</a></div>`).join('')}</div>` : '<p class="soft">No page could be captured.</p>'}
      ${first ? `<h3>Visit record</h3>${facts([['Address opened', esc(first.url)], ['Final address', esc(first.final_url)], ['Redirects', list(first.redirects, 'None')], ['Result', esc(first.outcome) + (first.note ? ` <span class="soft">(${esc(first.note)})</span>` : '')], ['Page title', list(first.title)], ['QR codes', list([...new Set(s.pages.flatMap(x => x.qr || []))], 'None')], ['Blocked attempts to send data', list(s.blocked_writes, 'None')]])}` : ''}
      ${first?.text ? `<details><summary>Visible text</summary><p class="wrap">${esc(first.text).replaceAll('\n', '<br>')}</p></details>` : ''}</section>
    <section class="card scroll"><h2>Fingerprints</h2>${s.fingerprints.length ? `<table><thead><tr><th>Identifier<th>Strength<th>Also found on</thead><tbody>${s.fingerprints.map(f => `<tr><td><b>${fpName(f.type)}</b> ${f.current ? '' : tag('No longer present', '')}<br><span class="mono">${esc(f.value)}</span><br><span class="soft">${esc(f.detail)}</span><td>${nice(f.strength)}<td class="wrap">${f.shared.map(x => `<a href="#/sites/${x.id}">${esc(x.host)}</a>`).join(', ') || '<span class="soft">No other site</span>'}</tr>`).join('')}</tbody></table>` : '<p class="soft">None found.</p>'}</section>
  </div><div>
    ${canReview ? `<section class="card"><h2>Officer decision</h2><p>${s.review ? `${tag(s.verification)} ${nice(s.review.decision)} by ${esc(s.review.by)}, ${when(s.review.at)}` : 'No decision yet. A notice needs one.'}</p>
      <form id="review"><label class="field">Category<select name="category">${s.categories.map(c => `<option value="${esc(c.id)}" ${c.id === (s.review && s.review.category !== 'benign' ? s.review.category : a.category.id) ? 'selected' : ''}>${esc(c.label)}</option>`).join('')}</select></label><label class="field">Remarks<textarea name="remarks" rows="2" maxlength="2000"></textarea></label>
      <div class="actions"><button class="primary" value="${a.category.id === 'undetermined' || a.category.id === 'benign' ? 'modify' : 'accept'}" id="main">Accept suggestion</button><button value="reject">Reject</button><button value="further">Needs more checks</button><button value="benign">Benign</button></div></form>
      ${s.verification === 'Confirmed' ? `<h3>Draft a notice for this site only</h3><div class="actions"><button data-notice="registrar" ${i.registrar ? '' : 'disabled'}>To the registrar</button><button data-notice="hosting" ${i.hosting ? '' : 'disabled'}>To the hosting provider</button></div>` : ''}</section>` : ''}
    <section class="card"><h2>Payment</h2>${facts([['Payment risk', `<b>${p.risk}%</b> from ${plural(p.flags, 'red flag')}`], ['Payment mode', list(p.modes, 'Not identified')], ['Gateway', list(p.gateways, 'Not identified')], ['Beneficiary shown', list(p.beneficiary, 'Not visible')], ['Identifiers', list(p.identifiers, 'None')], ['Anonymous payment', yesNo(p.anonymous)], ['Suspicious payment', yesNo(p.suspicious)], ['Unauthorised gateway', esc(p.gateway_status)]])}</section>
    <section class="card"><h2>Domain</h2>${facts([['Registrar', list(i.registrar)], ['Registered', i.created ? `${when(i.created)} (${plural(a.age_days, 'day')} ago)` : list(null)], ['Expires', i.expires ? when(i.expires) : list(null)], ['Status', list(i.status)], ['Abuse contact', list(i.abuse_email)], ['Contact e-mail', list(i.contact_email)], ['IP address', list(i.ip)], ['Hosting', list(i.hosting)], ['Network', list(i.asn)], ['CDN or proxy', list(i.cdn, 'None seen')], ['Nameservers', list(i.nameservers)], ['Mail servers', list(i.mx, 'None')], ['Certificate', tls ? `${esc(tls.issuer || 'None')}, ${tls.valid ? `valid to ${when(tls.valid_to)}` : `<span class="error">${esc(tls.error)}</span>`}` : list(null)], ['Blacklist', esc(a.blacklist) + (a.blacklist_sources.length ? ` (${esc(a.blacklist_sources.join(', '))})` : '')], ['Sources', list(i.sources, 'None')], ...(i.errors?.length ? [['Not available', esc(i.errors.join('; '))]] : [])])}</section>
    <section class="card"><h2>Complaints</h2>${s.complaint_list.map(c => `<details><summary>${esc(c.ref)}${c.district ? `, ${esc(c.district)}` : ''}</summary><p class="wrap">${esc(c.narrative).replaceAll('\n', '<br>')}</p></details>`).join('') || '<p class="soft">No complaint names this site.</p>'}</section>
    <section class="card"><h2>History</h2>${s.reviews.map(r => `<p>${when(r.at)}: ${nice(r.decision)} by ${esc(r.by)}${r.remarks ? `. ${esc(r.remarks)}` : ''}</p>`).join('')}${s.alerts.map(x => `<p>${when(x.at)}: <b>${esc(x.title)}</b><br>${esc(x.detail).replaceAll('\n', '<br>')}</p>`).join('')}${s.history.slice().reverse().map(h => `<p class="soft">${when(h.at)}: ${esc(h.outcome)}${h.ip ? `, ${esc(h.ip)}` : ''}</p>`).join('')}</section>
  </div></div>`;
  const form = root.querySelector('#review');
  if (form) {
    const main = form.querySelector('#main'), suggested = main.value === 'accept' ? a.category.id : null;
    const sync = () => { const same = form.category.value === suggested; main.value = same ? 'accept' : 'modify'; main.textContent = same ? 'Accept suggestion' : 'Confirm as chosen category'; };
    form.category.onchange = sync; sync();
    form.onsubmit = async e => { e.preventDefault(); if (await act(e.submitter, () => post(`/sites/${id}/review`, { decision: e.submitter.value, category: form.category.value, remarks: form.remarks.value }), 'Decision saved.')) reload(); };
  }
  root.querySelectorAll('[data-flag]').forEach(b => { b.onclick = async () => { if (await act(b, () => post(`/sites/${id}/flag`, { flag: b.dataset.flag, decision: b.dataset.d }), 'Score updated.')) reload(); }; });
  root.querySelectorAll('[data-notice]').forEach(b => { b.onclick = async () => { if (await act(b, () => post('/notices', { site_id: id, kind: b.dataset.notice }), 'Notice drafted.')) location.hash = '#/notices'; }; });
  root.querySelector('#recheck')?.addEventListener('click', async e => { if (await act(e.target, () => post(`/sites/${id}/recapture`), 'The visit is queued.')) poll(); });
  root.querySelector('#mon')?.addEventListener('click', async e => { if (await act(e.target, () => post(`/sites/${id}/monitor`, { on: !s.monitored }), s.monitored ? 'Monitoring stopped.' : 'This site will be re-checked regularly.')) reload(); });
}

const decide = (b, body, text) => act(b, () => post('/links', body), text).then(r => r && reload());
function nearSection(near, byId) {
  if (!near.length) return '';
  const why = x => x.conflict ? `They share this, but take money through different merchant accounts. It may be one operator with two accounts, or two operators with the same supplier.` : 'They share weaker identifiers only.';
  return `<section class="card"><h2>Possible links</h2><p class="soft">These sites stay separate unless an officer joins them.</p>${near.map((x, n) => `<div class="flag"><b class="w">?</b><div class="wrap">${[x.a, x.b].map(k => `<a href="#/sites/${k}">${esc(byId[k].host)}</a>${byId[k].operator ? ` (Operator ${esc(byId[k].operator)})` : ''}`).join(' and ')}<br>${x.shared.map(k => `${fpName(k.type)}: <span class="mono">${esc(k.value)}</span>`).join('<br>')}<br>${why(x)}</div><div class="actions"><button class="small" data-near="${n}" data-d="approve">Join</button><button class="small" data-near="${n}" data-d="reject">Dismiss</button></div></div>`).join('')}</section>`;
}
function bindNear(root, near) {
  root.querySelectorAll('[data-near]').forEach(b => { const x = near[b.dataset.near]; b.onclick = () => decide(b, { kind: 'sites', a: String(x.a), b: String(x.b), decision: b.dataset.d }, 'Links updated.'); });
}

/** The chain that joins two sites, one plain sentence per step, and what would break it. */
function explainLink(r, byId) {
  const host = k => `<a href="#/sites/${k}">${esc(byId[k].host)}</a>`, code = x => `${fpName(x.type)} <span class="mono">${esc(x.value)}</span>`;
  if (!r.linked) return '<p>VALAI does not link these two sites any more.</p>';
  const via = r.steps.slice(0, -1).map(s => esc(byId[s.b].host));
  const relies = r.relies_on.map(x => x.officer ? `the decision by ${esc(x.officer)}` : code(x));
  return `<p><b>${via.length ? `They share no strong identifier directly. They are linked through ${via.join(', then ')}.` : 'They are linked directly.'}</b></p>
    <ol class="plan">${r.steps.map(s => `<li><div class="wrap">${host(s.a)} and ${host(s.b)} ${s.shared.length ? `${esc(s.shared[0].meaning)}: <span class="mono">${esc(s.shared[0].value)}</span>. <span class="soft">${esc(s.shared[0].doubt)}</span>${s.shared.length > 1 ? `<br>They also share: ${s.shared.slice(1).map(code).join(', ')}.` : ''}${s.officer ? '<br>' : ''}` : ''}${s.officer ? `${s.shared.length ? 'They ' : ''}were joined by ${esc(s.officer.by)}, ${when(s.officer.at)}.` : ''}</div></li>`).join('')}</ol>
    <p>${relies.length ? `<b>${relies.length === 1 ? 'This link depends on one thing' : 'This link breaks if any one of these is wrong'}:</b> ${relies.join('; ')}. Check ${relies.length === 1 ? 'it' : 'them'} before you confirm the operator.` : '<b>No single identifier decides this link.</b> Rejecting any one of them would leave the two sites linked.'}</p>`;
}

async function operators(root, id, [from, to] = []) {
  const d = await api('/operators'), byId = Object.fromEntries(d.sites.map(s => [s.id, s])), near = d.possible.filter(x => byId[x.a] && byId[x.b]);
  if (!d.operators.length) { root.innerHTML = head('Operators', 'Sites that share strong fingerprints are likely run by the same people.') + job + '<section class="card empty"><h2>No operators yet</h2><p>An operator appears when two captured sites share a merchant key, UPI ID, chat account or another strong identifier.</p></section>' + nearSection(near, byId); bindNear(root, near); return; }
  const o = d.operators.find(x => x.id === Number(id)) || d.operators[0], links = d.links.filter(l => l.operator_id === o.id), members = o.sites.map(x => byId[x]);
  const pending = members.filter(s => s.verification === 'Pending');
  root.innerHTML = `${head('Operators', 'Sites that share strong fingerprints are likely run by the same people.')}${job}
    <div class="ops">${d.operators.map(x => `<button data-op="${x.id}" aria-pressed="${x === o}">Operator ${esc(x.label)} (${x.size})</button>`).join('')}</div>
    <section class="card"><div class="head"><div><h2>Operator ${esc(o.label)}: ${plural(o.size, 'site')}, ${plural(o.complaints, 'complaint')}</h2><p>${o.confirmed_at ? `${tag('Confirmed')} by ${esc(o.confirmed_by)}, ${when(o.confirmed_at)}. New sites with these fingerprints raise an alert.` : 'Check the shared identifiers below, then confirm that one operator is behind these sites.'}</p></div>${o.confirmed_at ? '' : '<button class="primary" id="confirm">Confirm operator</button>'}</div>
      <div id="graph"></div><div class="legend"><span><i class="k1"></i>Website</span><span><i class="k2"></i>Strong fingerprint</span><span><i class="k3"></i>Supporting fingerprint</span><span><i class="k4"></i>Chain explained below</span></div></section>
    <section class="card"><h2>Why are two sites linked?</h2><div class="filters">${[['from', 'First site'], ['to', 'Second site']].map(([k, text]) => `<select id="${k}" aria-label="${text}">${members.map(s => `<option value="${s.id}">${esc(s.host)}</option>`).join('')}</select>`).join('')}</div><div id="why" aria-live="polite"></div></section>
    <section class="card"><h2>Takedown plan: ${plural(o.plan.steps.length, 'notice')} instead of ${o.plan.baseline}</h2><p class="soft">${o.plan.method === 'exact' ? 'No smaller set of notices stops every site.' : 'Chosen step by step, largest effect first.'} A site counts as stopped when it goes offline or when every payment route on it is blocked.</p>
      <ol class="plan">${o.plan.steps.map((x, n) => { const wait = x.sites.filter(k => byId[k].verification !== 'Confirmed').length; return `<li><div><b>${esc(x.target)}</b> <span class="soft">${esc(d.kinds[x.kind])}</span><br>Stops ${plural(x.newly_stopped.length, 'site')}${n ? ' more' : ''}: ${x.newly_stopped.map(k => esc(byId[k].host)).join(', ')}<br><span class="mono soft">${x.identifiers.map(esc).join(', ')}</span></div><div class="actions"><button data-step="${n}" ${wait ? 'disabled' : ''}>Draft notice</button>${wait ? `<span class="soft">${plural(wait, 'site')} to verify first</span>` : ''}</div></li>`; }).join('')}</ol></section>
    <section class="card scroll"><div class="head"><h2>Sites</h2>${pending.length ? '<div class="actions"><button id="tick">Tick all pending</button><button class="primary" id="accept" disabled>Accept ticked suggestions</button></div>' : ''}</div><table><thead><tr>${pending.length ? '<th><span class="soft">Tick</span>' : ''}<th>Site<th>Risk<th>Suggested type<th>Officer</thead><tbody>${members.map(s => `<tr>${pending.length ? `<td>${s.verification === 'Pending' ? `<input type="checkbox" value="${s.id}" aria-label="Select ${esc(s.host)}">` : ''}` : ''}<td class="wrap"><a href="#/sites/${s.id}">${esc(s.host)}</a><td>${tag(s.level)} ${s.risk}%<td>${esc(s.category)}<td>${tag(s.verification)}</tr>`).join('')}</tbody></table></section>
    <section class="card scroll"><h2>Evidence for each link</h2><table><thead><tr><th>Shared identifier<th>Strength<th class="num">Sites<th></thead><tbody>${links.sort((a, b) => (a.strength < b.strength ? 1 : -1) || b.sites.length - a.sites.length).map(l => `<tr><td><b>${fpName(l.type)}</b> <span class="soft">${esc(l.detail)}</span><br><span class="mono">${esc(l.value)}</span><td>${nice(l.strength)}<td class="num">${l.sites.length}<td>${l.rejected ? tag('Rejected') : `<button class="small danger" data-t="${esc(l.type)}" data-v="${esc(l.value)}">Not evidence</button>`}</tr>`).join('')}</tbody></table></section>
    ${nearSection(near, byId)}
    ${d.decisions.length ? `<section class="card"><h2>Link decisions</h2>${d.decisions.map((x, n) => `<div class="flag"><b class="w"></b><div class="wrap">${x.decision === 'approve' ? 'Joined' : 'Rejected'}: ${x.kind === 'sites' ? `${esc(byId[x.a]?.host)} and ${esc(byId[x.b]?.host)}` : `${fpName(x.a)} <span class="mono">${esc(x.b)}</span>`}<br><span class="soft">${esc(x.by)}, ${when(x.at)}</span></div><button class="small" data-undo="${n}">Undo</button></div>`).join('')}</section>` : ''}`;
  const draw = chain => drawOperator(root.querySelector('#graph'), members, links.filter(l => !l.rejected), fpName, chain);
  const first = root.querySelector('#from'), second = root.querySelector('#to'), why = root.querySelector('#why');
  const has = k => o.sites.includes(Number(k));
  first.value = has(from) ? from : o.sites[0];
  second.value = has(to) && to !== first.value ? to : o.sites.find(k => k !== Number(first.value));
  const explain = async () => {
    const a = first.value, b = second.value;
    if (a === b) { why.innerHTML = '<p>Choose two different sites.</p>'; return draw([]); }
    let r, text;
    try { r = await api(`/links/explain?a=${a}&b=${b}`); text = explainLink(r, byId); } catch (e) { text = `<p class="error">${esc(e.message)}</p>`; }
    if (first.value !== a || second.value !== b) return; // a newer choice is already loading
    why.innerHTML = text; draw(r?.steps ?? []);
  };
  // The choice is kept in the address, so a background refresh does not lose it.
  const choose = () => { history.replaceState(null, '', `#/operators/${o.id}/${first.value}/${second.value}`); explain(); };
  first.onchange = choose; second.onchange = choose;
  await explain();
  root.querySelectorAll('[data-op]').forEach(b => { b.onclick = () => { location.hash = '#/operators/' + b.dataset.op; }; });
  root.querySelector('#confirm')?.addEventListener('click', async e => {
    const v = await ask(`Confirm Operator ${o.label}`, `<p>You confirm that one operator is behind ${plural(o.size, 'site')}, based on the shared identifiers.</p><label class="field">Remarks<textarea name="remarks" rows="3" maxlength="2000"></textarea></label>`, 'Confirm operator');
    if (v && await act(e.target, () => post(`/operators/${o.id}/confirm`, v), 'Operator confirmed.')) reload();
  });
  const boxes = [...root.querySelectorAll('input[type=checkbox]')], accept = root.querySelector('#accept');
  const count = () => { const n = boxes.filter(b => b.checked).length; accept.disabled = !n; accept.textContent = n ? `Accept ${plural(n, 'suggestion')}` : 'Accept ticked suggestions'; };
  boxes.forEach(b => { b.onchange = count; });
  root.querySelector('#tick')?.addEventListener('click', () => { boxes.forEach(b => { b.checked = true; }); count(); });
  accept?.addEventListener('click', async () => { if (await act(accept, () => post('/reviews', { site_ids: boxes.filter(b => b.checked).map(b => Number(b.value)) }), 'Decisions saved.')) reload(); });
  root.querySelectorAll('[data-step]').forEach(b => { b.onclick = async () => { if (await act(b, () => post('/notices', { operator_id: o.id, step: Number(b.dataset.step) }), 'Notice drafted.')) location.hash = '#/notices'; }; });
  root.querySelectorAll('[data-t]').forEach(b => { b.onclick = async () => { if (await ask('Reject this identifier?', '<p>VALAI will stop using it to link sites, and the group may split. You can undo this.</p>', 'Reject identifier')) decide(b, { kind: 'fingerprint', a: b.dataset.t, b: b.dataset.v, decision: 'reject' }, 'Links updated.'); }; });
  bindNear(root, near);
  root.querySelectorAll('[data-undo]').forEach(b => { const x = d.decisions[b.dataset.undo]; b.onclick = () => decide(b, { kind: x.kind, a: x.a, b: x.b, decision: 'undo' }, 'Decision undone.'); });
}

async function accounts(root) {
  const [items, rules] = await Promise.all([api('/indicators'), api('/rules')]);
  const social = ['instagram', 'facebook', 'telegram', 'whatsapp', 'social'], shown = items.filter(i => !['url', 'domain', 'unclear_site'].includes(i.type));
  root.innerHTML = `${head('Accounts named', 'Phone numbers, payment IDs and social accounts named in complaints. Repeated ones come first.')}<section class="card scroll">${shown.length ? `<table><thead><tr><th>Type<th>Value<th class="num">Complaints<th>Named in<th></thead><tbody>${shown.map((i, n) => `<tr><td>${nice(i.type)}<td class="mono">${esc(i.value)}<td class="num">${i.complaints}<td class="wrap soft">${esc(i.refs.replaceAll(',', ', '))}<td>${social.includes(i.type) ? `<button class="small" data-n="${n}">Draft notice</button>` : ''}</tr>`).join('')}</tbody></table>` : '<p class="soft">None yet. Import a complaint sheet first.</p>'}</section>`;
  root.querySelectorAll('[data-n]').forEach(b => { b.onclick = async () => {
    const i = shown[b.dataset.n];
    const v = await ask('Draft a platform notice', `<p>Only continue if you have checked <b>${esc(i.value)}</b> yourself. Your name goes on the finding.</p><label class="field">Verified category<select name="category" required><option value="">Choose</option>${rules.categories.map(c => `<option value="${esc(c.id)}">${esc(c.label.replace(' website', ''))}</option>`).join('')}</select></label>`, 'Draft notice');
    if (v && await act(b, () => post('/notices', { handle_type: i.type, handle: i.value, category: v.category }), 'Notice drafted.')) location.hash = '#/notices';
  }; });
}

async function notices(root) {
  const items = await api('/notices');
  root.innerHTML = `${head('Notices', 'VALAI drafts notices and never sends them. An administrator approves each one.')}${items.map(n => `<section class="card"><div class="head"><div><h2>${esc(n.target)}</h2><p>${esc(n.kind_label)}${n.operator ? `, Operator ${esc(n.operator)}` : ''}. ${esc(n.subject)}.</p></div>${tag(nice(n.status), n.status === 'draft' ? 'Pending' : 'Confirmed')}</div>
    <p class="wrap">${(n.sites.length ? n.sites : n.identifiers).map(esc).join('<br>')}</p><p class="soft">Drafted by ${esc(n.by)}, ${when(n.at)}${n.approved_by ? `. ${n.status === 'issued' ? 'Marked as issued' : 'Approved'} by ${esc(n.approved_by)}, ${when(n.approved_at)}` : ''}</p>
    <div class="actions"><button data-get="${n.id}/docx">Word file</button><button data-get="${n.id}/pdf">PDF</button>${me.role === 'admin' && n.status !== 'issued' ? `<button class="primary" data-s="${n.id}" data-to="${n.status === 'draft' ? 'approved' : 'issued'}">${n.status === 'draft' ? 'Approve' : 'Mark as issued'}</button>` : ''}</div></section>`).join('') || '<section class="card empty"><h2>No notices yet</h2><p>Open an operator, verify its sites, then draft the notices in its takedown plan.</p><a href="#/operators">Go to operators</a></section>'}`;
  root.querySelectorAll('[data-get]').forEach(b => { b.onclick = () => download(b, '/notices/' + b.dataset.get); });
  root.querySelectorAll('[data-s]').forEach(b => { b.onclick = async () => {
    const issue = b.dataset.to === 'issued';
    if (await ask(issue ? 'Mark as issued?' : 'Approve this notice?', issue ? '<p>Use this after the signed notice has gone out by official channels. The sites are then recorded as actioned.</p>' : '<p>Read the file first. Approval removes the draft marking and records your name.</p>', issue ? 'Mark as issued' : 'Approve') && await act(b, () => post(`/notices/${b.dataset.s}/status`, { status: b.dataset.to }), 'Notice updated.')) reload();
  }; });
}

/** The names picked in the last look for new sites, with the clue behind each choice. */
function watchCard(w) {
  if (!w) return '<section class="card"><h2>Last look for new sites</h2><p class="soft">VALAI has not looked yet. It looks by itself every few hours while it is running.</p></section>';
  const result = x => !x.checked ? tag('Not visited yet') : x.operator ? `<a href="#/sites/${x.site_id}">${tag(`Operator ${x.operator}`, 'Critical')}</a>` : x.possible ? `<a href="#/sites/${x.site_id}">${tag('Possible link', 'Medium')}</a>` : 'No match';
  const rows = [...w.visited].sort((a, b) => Boolean(b.operator || b.possible) - Boolean(a.operator || a.possible));
  return `<section class="card" id="round"><h2>Last look for new sites</h2><div class="answer"><div><strong>${w.new.toLocaleString()}</strong>new names</div><div><strong>${w.visited.length}</strong>chosen to visit</div><div><strong>${w.waiting}</strong>waiting for the next look</div></div>
    <p></p><p class="soft">VALAI cannot visit every new site, so it starts with the names that look most like known scams. ${when(w.at)}. A clue in a name is only a reason to look. It is not evidence.</p>
    ${rows.length ? `<details><summary>See the names and why they were chosen</summary><div class="scroll"><table><thead><tr><th>Name and reason<th>Result</thead><tbody>${rows.map(x => `<tr><td>${esc(x.host)}<br><span class="soft">${x.reasons.map(esc).join('<br>') || 'No clue in the name. It filled a free place.'}</span><td>${result(x)}</tr>`).join('')}</tbody></table></div></details>` : ''}</section>`;
}

/** Real names from a public log. They are plain text on purpose: a link would invite someone to open one. */
function realNamesCard(r) {
  if (r && !r.error && r.strong === undefined) r = null; // saved before clues were split into strong and weak
  const table = names => `<div class="scroll"><table><thead><tr><th>Name<th>Clues in the name</thead><tbody>${names.map(x => `<tr><td class="wrap">${esc(x.host)}<td>${x.reasons.map(esc).join('<br>')}</tr>`).join('')}</tbody></table></div>`;
  const strong = r?.picked?.filter(x => x.strong) || [], weak = r?.picked?.filter(x => !x.strong) || [];
  const found = !r ? '' : r.error ? `<p></p><p class="error">The last try failed: ${esc(r.error)}.</p>` : `<p></p><div class="answer"><div><strong>${r.names.toLocaleString()}</strong>names read</div><div><strong>${r.strong.toLocaleString()}</strong>with strong clues</div><div><strong>${(r.clues - r.strong).toLocaleString()}</strong>with a weak clue</div><div><strong>0</strong>visited</div></div>
    <p></p><p class="soft">Read ${when(r.at)} from ${esc(r.log)}. These come from certificates logged since ${when(r.since)}. Some are renewals, so a name here may not be new.</p>
    <h3>Strong clues: VALAI would start here</h3>${strong.length ? `<p>These imitate a known name, or have clues of two different kinds. That is still not proof, so <b>do not open or report a site because it is listed here</b>.</p>${table(strong)}` : '<p>None this time. That is normal: most new names are honest.</p>'}
    ${weak.length ? `<details><summary>See ${weak.length} of the names with a weak clue</summary><p class="soft">One common word, such as "casino", says little by itself. Most of these are probably honest or meant for other countries.</p>${table(weak)}</details>` : ''}`;
  return `<section class="card" id="real"><h2>Real names, no visits</h2><p>See how VALAI would choose on the real internet. It reads about 10,000 of the newest certificates from a public log. It opens none of the sites and adds nothing to the case.</p>
    <p class="soft">The log service will see this computer's internet address, as any website does. This uses about 15 MB.</p><button id="names">Read real names</button>${found}</section>`;
}

const tryNamesCard = `<section class="card"><h2>Test your own names</h2><p>Think like a scammer, then like an honest shop. Invent names of both kinds, one on each line, and see which ones VALAI would pick.</p>
  <form id="try"><label class="field">Invented names<textarea name="names" rows="5" required placeholder="easy-loan-chennai&#10;lakshmi-sweets"></textarea></label><button>Check these names</button></form>
  <p class="soft">Nothing is saved and nothing is visited.</p><div id="tried" aria-live="polite"></div></section>`;
async function tryNames(e) {
  e.preventDefault();
  const names = new FormData(e.target).get('names').split('\n').map(n => n.trim()).filter(Boolean);
  const wrong = names.find(n => !/^[A-Za-z0-9.-]{1,253}$/.test(n));
  if (!names.length || wrong || names.length > 50) return toast(wrong ? `"${wrong}" is not a website name. Use letters, numbers, dots and hyphens, without spaces.` : 'Type between 1 and 50 names.', true);
  const found = await act(e.target.querySelector('button'), () => post('/names/try', { names }));
  if (!found) return;
  const level = x => x.strong ? tag('Strong', 'Critical') : x.score ? tag('Weak', 'Medium') : tag('No clue');
  document.getElementById('tried').innerHTML = `<div class="scroll"><table><thead><tr><th>Name<th>Pick<th>Clues in the name</thead><tbody>${found.map(x => `<tr><td class="wrap">${esc(x.host)}<td>${level(x)}<td>${x.reasons.map(esc).join('<br>') || 'None'}</tr>`).join('')}</tbody></table></div>`;
}

async function newSites(root) {
  const [round, real] = await Promise.all([api('/watch'), api('/names')]);
  root.innerHTML = `${head('New sites', 'Finding scam sites before anyone complains.', '<button class="primary" id="watch">Look for new sites</button>')}${job}${watchCard(round)}${tryNamesCard}${realNamesCard(real)}`;
  root.querySelector('#try').onsubmit = tryNames;
  root.querySelector('#watch').onclick = async e => { if (await act(e.target, () => post('/jobs/watch'), 'Looking for new sites by known operators.')) poll(); };
  root.querySelector('#names').onclick = async e => { if (await act(e.target, () => post('/jobs/names'), 'Reading a public log. This takes about 20 seconds.')) poll(); };
}

async function alerts(root) {
  const items = await api('/alerts');
  root.innerHTML = `${head('Alerts', 'New sites by known operators, and changes on sites VALAI has visited before.', `<button id="monitor">Re-check monitored sites</button>${items.some(a => !a.seen_by) ? '<button class="primary" id="seen">Mark all as read</button>' : ''}`)}${job}
    ${items.map(a => `<section class="card ${a.seen_by ? '' : 'job'}"><h2>${a.site_id ? `<a href="#/sites/${a.site_id}">${esc(a.title)}</a>` : esc(a.title)}</h2><p class="wrap">${esc(a.detail).replaceAll('\n', '<br>')}</p><p class="soft">${when(a.at)}${a.seen_by ? `, read by ${esc(a.seen_by)}` : ''}</p></section>`).join('') || '<section class="card empty"><h2>No alerts</h2><p>VALAI re-checks confirmed sites and watches for new ones while it is running.</p></section>'}`;
  root.querySelector('#monitor').onclick = async e => { if (await act(e.target, () => post('/jobs/monitor'), 'Re-check started.')) poll(); };
  root.querySelector('#seen')?.addEventListener('click', async e => { if (await act(e.target, () => post('/alerts/seen'))) { await poll(); reload(); } });
}

async function evidence(root) {
  const log = await api('/audit');
  root.innerHTML = `${head('Evidence log', 'Each entry carries the hash of the one before it, so any later change shows up.', '<button class="primary" id="verify">Check integrity</button>')}<section class="card" id="result" hidden></section><section class="card scroll"><table><thead><tr><th>Entry<th>Time<th>Who<th>Action<th>Detail<th>Hash</thead><tbody>${log.map(a => `<tr><td>${a.id}<td>${when(a.at)}<td>${esc(a.actor)}<td>${nice(a.action)}<td class="mono">${esc(Object.entries(JSON.parse(a.detail)).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`).join('; ')).slice(0, 900)}<td class="mono" title="${a.hash}">${a.hash.slice(0, 12)}</tr>`).join('')}</tbody></table>${log.length === 300 ? '<p class="soft">Showing the latest 300 entries.</p>' : ''}</section>`;
  root.querySelector('#verify').onclick = async e => {
    const r = await act(e.target, () => api('/audit/verify')); if (!r) return;
    const box = root.querySelector('#result'); box.hidden = false;
    box.innerHTML = r.ok ? `<h2>${tag('Intact', 'Low')} Nothing has been altered</h2><p>${plural(r.audit_entries, 'log entry').replace('entrys', 'entries')} and ${plural(r.evidence_files, 'evidence file')} match their recorded hashes.</p><p class="soft">Write this value in the case diary. It fixes the log as it stands now:</p><p class="mono">${r.head}</p>`
      : `<h2>${tag('Altered', 'Critical')} The record has been changed</h2>${r.broken_at ? `<p>The log breaks at entry ${r.broken_at}.</p>` : ''}${r.bad_evidence.map(b => `<p class="wrap">${esc(b.name)}: ${esc(b.problem)}</p>`).join('')}`;
  };
}

async function settings(root) {
  const admin = me.role === 'admin';
  const [rules, intel, users] = await Promise.all([api('/rules'), api('/intel'), admin ? api('/users') : []]), dis = admin ? '' : 'disabled';
  const every = [...Object.entries(rules.flags).map(([id, f]) => ({ id, ...f })), ...rules.keyword_flags];
  root.innerHTML = `${head('Settings', admin ? 'Changes apply at once and are written to the evidence log.' : 'Only an administrator can change the rules.')}
    <form id="weights" class="card"><h2>Red-flag weights</h2><p class="soft">0 turns a flag off. Higher weights push the score up faster.</p><div class="grid">${['domain', 'content', 'payment', 'intelligence'].map(g => `<div><h3>${nice(g)}</h3>${every.filter(f => f.group === g).map(f => `<label class="actions"><input type="number" min="0" max="100" name="${esc(f.id)}" value="${f.weight}" required ${dis}><span>${esc(f.label)}</span></label>`).join('')}</div>`).join('')}</div>
      <h3>Risk levels start at</h3><div class="actions">${['medium', 'high', 'critical'].map(l => `<label>${nice(l)} <input type="number" min="1" max="100" name="level_${l}" value="${rules.levels[l]}" required ${dis}></label>`).join('')}</div>${admin ? '<p></p><button class="primary">Save weights</button>' : ''}</form>
    <div class="grid"><section class="card"><h2>Blacklist and intelligence</h2><p>${plural(intel.total, 'entry').replace('entrys', 'entries')} in the local database.</p>${rules.blacklist_sources.map((b, n) => `<p><label><input type="checkbox" data-src="${n}" ${b.enabled ? 'checked' : ''} ${dis}> ${esc(b.name)}</label> <span class="soft">${esc(b.reason)}, ${esc(b.reliability)} reliability</span></p>`).join('')}
      <div class="actions"><button id="lists">Update blacklists now</button>${admin ? '<input type="file" id="ifile" accept=".csv,.xlsx" hidden aria-label="Intelligence list"><button id="iup">Import list</button>' : ''}</div><details><summary>Latest entries</summary>${intel.entries.slice(0, 50).map(e => `<p class="wrap"><b>${esc(e.value)}</b>: ${esc(e.status)}. ${esc(e.reason)} <span class="soft">(${esc(e.source)})</span></p>`).join('')}</details><details><summary>Import format</summary><p>Columns: type, value, status, source, reliability, reason. Status is blacklisted, reported, monitoring, actioned or whitelisted.</p></details></section>
    <section class="card"><h2>Your password</h2><form id="pw"><label class="field">Current password<input type="password" name="current" autocomplete="current-password" required></label><label class="field">New password<input type="password" name="new" minlength="10" autocomplete="new-password" required></label><button>Change password</button></form></section></div>
    ${admin ? `<section class="card"><div class="head"><h2>People</h2><button id="adduser">Add a person</button></div><table><tbody>${users.map(u => `<tr><td>${esc(u.username)}<td>${u.role === 'admin' ? 'Administrator' : 'Officer'}<td>${u.username === me.username ? '' : `<button class="small danger" data-del="${u.id}">Remove</button>`}</tr>`).join('')}</tbody></table></section>
    <section class="card"><h2>All rules</h2><p class="soft">Add fraud categories, keyword flags, blacklist sources, brands, watch feeds and notice wording here. VALAI checks the rules before saving them.</p><form id="raw"><textarea class="code" name="rules" spellcheck="false" aria-label="All rules as JSON">${esc(JSON.stringify(rules, null, 2))}</textarea><p class="error" role="alert" hidden></p><div class="actions"><button class="primary">Save all rules</button><button type="button" id="reset" class="danger">Restore defaults</button></div></form></section>` : ''}`;
  const save = r => api('/rules', { method: 'PUT', body: r });
  root.querySelector('#weights').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target), r = structuredClone(rules);
    for (const [id, x] of Object.entries(r.flags)) x.weight = Number(f.get(id));
    for (const x of r.keyword_flags) x.weight = Number(f.get(x.id));
    for (const l of ['medium', 'high', 'critical']) r.levels[l] = Number(f.get('level_' + l));
    if (await act(e.submitter, () => save(r), 'Weights saved. Scores updated.')) reload();
  };
  root.querySelectorAll('[data-src]').forEach(b => { b.onchange = async () => { const r = structuredClone(rules); r.blacklist_sources[b.dataset.src].enabled = b.checked; if (await act(b, () => save(r), 'Source saved.')) reload(); else b.checked = !b.checked; }; });
  root.querySelector('#lists').onclick = async e => { if (!rules.blacklist_sources.some(b => b.enabled)) return toast('Turn on a blacklist source first.', true); if (await act(e.target, () => post('/jobs/blacklists'), 'Updating blacklists.')) poll(); };
  root.querySelector('#pw').onsubmit = async e => { e.preventDefault(); if (await act(e.submitter, () => post('/password', Object.fromEntries(new FormData(e.target))), 'Password changed.')) e.target.reset(); };
  if (!admin) return;
  const ifile = root.querySelector('#ifile');
  root.querySelector('#iup').onclick = () => ifile.click();
  ifile.onchange = async () => { if (!ifile.files[0]) return; const body = new FormData(); body.append('file', ifile.files[0]); ifile.value = ''; if (await act(null, () => api('/intel/import', { method: 'POST', body }), r => `Entries saved: ${r.added}.`)) reload(); };
  root.querySelector('#adduser').onclick = async e => {
    const v = await ask('Add a person', '<label class="field">Username<input name="username" required pattern="[A-Za-z0-9_.\\-]{3,40}" title="3 to 40 letters, digits, dots, hyphens or underscores" autocomplete="off"></label><label class="field">First password<input name="password" type="password" minlength="10" required autocomplete="new-password"></label><label class="field">Role<select name="role"><option value="officer">Officer</option><option value="admin">Administrator</option></select></label>', 'Add person');
    if (v && await act(e.target, () => post('/users', v), 'Person added.')) reload();
  };
  root.querySelectorAll('[data-del]').forEach(b => { b.onclick = async () => { if (await ask('Remove this person?', '<p>They are signed out at once. Their past entries stay in the evidence log.</p>', 'Remove') && await act(b, () => api('/users/' + b.dataset.del, { method: 'DELETE' }), 'Person removed.')) reload(); }; });
  const raw = root.querySelector('#raw'), error = raw.querySelector('.error');
  raw.onsubmit = async e => { e.preventDefault(); error.hidden = true; try { await save(JSON.parse(raw.rules.value)); toast('Rules saved. Scores updated.'); reload(); } catch (err) { error.textContent = err instanceof SyntaxError ? `This is not valid JSON: ${err.message}` : err.message; error.hidden = false; } };
  root.querySelector('#reset').onclick = async e => { if (await ask('Restore the default rules?', '<p>This replaces every weight, category, source and notice setting you have changed.</p>', 'Restore defaults') && await act(e.target, () => post('/rules/reset'), 'Defaults restored.')) reload(); };
}

window.addEventListener('hashchange', () => { if (dialog.open) dialog.close(); route(); });
start();
