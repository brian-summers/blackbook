// Blackbook web console. Served as /app.js under a strict Content-Security-
// Policy: no inline handlers, no HTML strings. Names, values and messages come
// from other clients and the server, so every one of them reaches the page as
// a text node (textContent / append(string)) or a dataset entry, never as
// markup. Trusted Types makes any HTML-string DOM write throw.
'use strict';

const $ = s => document.querySelector(s);
const $$ = s => Array.from(document.querySelectorAll(s));
const out = $('#out'), inp = $('#cmd'), compl = $('#compl');
const pass = { profile:'', external:'' };
let cmdHistory = [], hpos = -1, busy = false, comp = [], comSel = -1;
let ctx = { profile:null, domain:null };
let cache = { secrets:[], files:[] };
let activeTab = 'secrets';

// Build an element. `props`: class, text, title, dataset, and on<event>
// listeners; children are nodes or strings (strings become text nodes).
function el(tag, props, ...kids){
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})){
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = String(v);
    else if (k === 'title') e.title = String(v);
    else if (k === 'dataset') Object.assign(e.dataset, v);
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else throw new Error('el: unsupported property ' + k);
  }
  for (const kid of kids.flat(Infinity)){
    if (kid == null || kid === false) continue;
    e.append(kid instanceof Node ? kid : String(kid));
  }
  return e;
}

// ===========================================================================
//  LAUNCH TOKEN — delivered in the URL fragment, kept in sessionStorage,
//  sent in a header. Never in a query string or a cookie.
// ===========================================================================
const TOKEN_KEY = 'bbk-console-token';
const TOKEN_HEADER = 'X-Blackbook-Console-Token';
const TOKEN_RE = /^[0-9a-f]{64}$/;
let memToken = null;   // if sessionStorage is unavailable

function storeToken(t){
  memToken = t;
  try { sessionStorage.setItem(TOKEN_KEY, t); } catch(e) {}
}
function readToken(){
  if (memToken) return memToken;
  try { const t = sessionStorage.getItem(TOKEN_KEY); if (t && TOKEN_RE.test(t)) return t; } catch(e) {}
  return null;
}
function forgetToken(){
  memToken = null;
  try { sessionStorage.removeItem(TOKEN_KEY); } catch(e) {}
}
// Take `#token=…` off the address bar (and out of history) at once.
function takeTokenFromUrl(){
  const m = /(?:^#|&)token=([0-9a-f]{64})(?:&|$)/.exec(location.hash || '');
  if (m) storeToken(m[1]);
  if (location.hash) clearFragment();
}
function clearFragment(){
  try { window.history.replaceState(null, '', location.pathname); } catch(e) { location.hash = ''; }
}
// Accept the whole printed address or the bare token.
function tokenFromPaste(s){
  s = (s || '').trim();
  const m = /token=([0-9a-f]{64})/.exec(s);
  if (m) return m[1];
  return TOKEN_RE.test(s) ? s : null;
}

let gateWaiters = [];
function needToken(){
  $('#tokenModal').classList.add('show');
  $('#tokenInput').focus();
  return new Promise(res => gateWaiters.push(res));
}
$('#tokenSave').addEventListener('click', ()=>{
  const t = tokenFromPaste($('#tokenInput').value);
  $('#tokenInput').value = '';
  if (!t){ const e=$('#tokenErr'); e.textContent='✗ that isn’t a console address or token'; e.classList.remove('hidden'); return; }
  $('#tokenErr').classList.add('hidden');
  storeToken(t);
  $('#tokenModal').classList.remove('show');
  const w = gateWaiters; gateWaiters = []; w.forEach(f=>f());
});
$('#tokenInput').addEventListener('keydown', e=>{ if (e.key==='Enter'){ e.preventDefault(); $('#tokenSave').click(); } });

// Every request: POST, JSON body, the token in its header.
async function api(path, body){
  const t = readToken();
  if (!t){ needToken(); throw new Error('the console needs its key'); }
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', [TOKEN_HEADER]: t },
    body: JSON.stringify(body || {}),
    cache: 'no-store', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer',
  });
  if (r.status === 401){ forgetToken(); needToken(); throw new Error('the console key was refused (did bbk web restart?)'); }
  if (!r.ok) throw new Error('HTTP ' + r.status + ': ' + (await r.text()).slice(0, 200));
  return r.json();
}
// /run with the session passphrases in the body.
function runLine(line, extPass){
  const ext = (extPass != null && extPass !== '') ? extPass : pass.external;
  return api('/run', { line, profile_passphrase: pass.profile, external_passphrase: ext });
}

// ===========================================================================
//  VIEW SWITCHING
// ===========================================================================
function setView(v){
  $$('#vtog button').forEach(b=>b.classList.toggle('on', b.dataset.view===v));
  $('#dash').classList.toggle('on', v==='dash');
  $('#term').classList.toggle('on', v==='term');
  if (v==='dash') loadDashboard();
  if (v==='term') inp.focus();
}
$$('#vtog button').forEach(b=> b.addEventListener('click', ()=> setView(b.dataset.view)));

// ===========================================================================
//  CONTEXT (profile + domain selectors)
// ===========================================================================
// What every structured call carries: profile, domain, and the passphrase in
// the POST body (never a query string).
function ctxBody(extra){
  return Object.assign({ profile: ctx.profile, domain: ctx.domain, passphrase: pass.profile }, extra || {});
}
// `--profile=P --domain=D ` for /run lines, quoted for the console tokenizer.
function ctxPrefix(withDomain){
  return (ctx.profile ? shq('--profile=' + ctx.profile) + ' ' : '')
       + (withDomain && ctx.domain ? shq('--domain=' + ctx.domain) + ' ' : '');
}
function option(value, text){ const o = el('option', { text }); o.value = value; return o; }

async function loadProfiles(){
  try{
    const j = await api('/api/ui/profiles');
    const sel = $('#selProfile');
    const names = j.profiles || [];
    sel.replaceChildren(...names.map(n => option(n, n)));
    ctx.profile = j.active || names[0] || null;
    if (ctx.profile) sel.value = ctx.profile;
    if (!names.length) sel.append(option('', '(no profiles)'));
  }catch(e){}
}
// Determine the profile's own user domain (e.g. ~admin) via whoami, so the
// dashboard defaults to where flag-less CLI commands would land — not just the
// first domain in the list.
async function userDomain(){
  try{
    const j = await runLine(ctxPrefix(false) + 'whoami');
    const m = (j.stdout || '').match(/user domain:\s*(\S+)/);
    return m ? m[1] : null;
  }catch(e){ return null; }
}

async function loadDomains(){
  const sel = $('#selDomain');
  try{
    const j = await api('/api/ui/domains', ctxBody({ domain: null }));
    const doms = (j.ok && j.domains && j.domains.length) ? j.domains : ['default'];
    sel.replaceChildren(...doms.map(n => option(n, n)));
    if (ctx.domain && doms.includes(ctx.domain)){
      sel.value = ctx.domain;                 // keep an explicit prior choice
    } else {
      // Prefer the profile's own user domain, else default, else first listed.
      const ud = await userDomain();
      ctx.domain = (ud && doms.includes(ud)) ? ud
                 : (doms.includes('default') ? 'default' : doms[0]);
      sel.value = ctx.domain;
    }
  }catch(e){
    sel.replaceChildren(option('default', 'default')); ctx.domain = 'default';
  }
}
$('#selProfile').addEventListener('change', async e=>{
  ctx.profile = e.target.value; ctx.domain = null;
  await loadDomains(); refreshStatus(); loadDashboard();
});
$('#selDomain').addEventListener('change', e=>{ ctx.domain = e.target.value; loadDashboard(); });

// ===========================================================================
//  DASHBOARD: secrets + files
// ===========================================================================
$$('#tabs button').forEach(b=> b.addEventListener('click', ()=>{
  activeTab = b.dataset.tab;
  $$('#tabs button').forEach(x=>x.classList.toggle('on', x===b));
  $('#paneSecrets').classList.toggle('on', activeTab==='secrets');
  $('#paneFiles').classList.toggle('on', activeTab==='files');
  applyFilter();
}));

async function loadDashboard(){
  await Promise.all([loadSecrets(), loadFiles()]);
}

function loading(what){
  return el('div', { class:'loading' }, el('span', { class:'spin', text:'▰▰▰' }), ' loading ' + what + '…');
}

async function loadSecrets(){
  const pane = $('#paneSecrets');
  pane.replaceChildren(loading('secrets'));
  try{
    const j = await api('/api/ui/secrets', ctxBody());
    if (!j.ok){ pane.replaceChildren(errBox(j.error, true)); cache.secrets = []; $('#cntSecrets').textContent = '0'; return; }
    cache.secrets = (j.data && j.data.resources) || [];
    $('#cntSecrets').textContent = String(cache.secrets.length);
    renderSecrets();
  }catch(e){ pane.replaceChildren(errBox(String(e))); }
}
async function loadFiles(){
  const pane = $('#paneFiles');
  pane.replaceChildren(loading('files'));
  try{
    const j = await api('/api/ui/files', ctxBody());
    if (!j.ok){ pane.replaceChildren(errBox(j.error, true)); cache.files = []; $('#cntFiles').textContent = '0'; return; }
    cache.files = (j.data && j.data.files) || [];
    $('#cntFiles').textContent = String(cache.files.length);
    renderFiles();
  }catch(e){ pane.replaceChildren(errBox(String(e))); }
}

function errBox(msg, passphrase){
  const text = msg || 'request failed';
  let hint = null;
  if (passphrase && /passphrase|encrypted|unlock/i.test(text)){
    hint = el('div', { class:'hint' },
      el('button', { class:'iconbtn', text:'🔑 Enter passphrase', onclick: ()=> openPassModal('profile') }));
  }
  return el('div', { class:'empty' }, el('div', { class:'big', text:'⚠' }), text, hint);
}

function fmtSize(n){
  n = +n || 0;
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n/1024).toFixed(1) + ' KB';
  return (n/1048576).toFixed(1) + ' MB';
}
function fmtDate(s){
  if (!s) return '—';
  // server emits RFC3339-ish; show date + HH:MM
  const d = new Date(s);
  if (isNaN(d)) return String(s);
  return d.toLocaleString(undefined,{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
}
const num = v => (v == null ? '' : String(+v));

// the rule/flag badges for a resource
function flagBadges(r){
  const f = r.flags || {};
  const b = (cls, text) => el('span', { class:'badge ' + cls, text });
  return [
    f.mfa_required        && b('mfa', 'mfa'),
    f.delete_on_read      && b('rule', 'burn-after-read'),
    f.max_reads != null   && b('rule', 'reads ' + num(r.read_count || 0) + '/' + num(f.max_reads)),
    f.rotate_on_read      && b('rule', 'rotate-on-read'),
    f.no_overwrite        && b('rule', 'immutable'),
    f.preserve_on_cleanup && b('rule', 'preserved'),
    r.threshold_k != null && b('quorum', 'quorum ' + num(r.threshold_k) + '-of-' + num(r.signatory_count || r.threshold_k)),
  ].filter(Boolean);
}

function kv(pairs){
  return el('dl', { class:'kv' }, pairs.flatMap(([k, v]) => [el('dt', { text:k }), el('dd', { text:v })]));
}

// One row card: header (click to open) + body.
function itemCard(name, icon, badges, updated, body){
  return el('div', { class:'item', dataset:{ name: String(name == null ? '' : name) } },
    el('div', { class:'ihead', onclick: e => e.currentTarget.parentElement.classList.toggle('open') },
      el('span', { class:'caret', text:'▶' }),
      el('span', { class:'ic', text:icon }),
      el('div', { class:'igrow' },
        el('div', { class:'iname', text:name }),
        el('div', { class:'imeta' }, badges)),
      el('span', { class:'iupd', text:fmtDate(updated) })),
    el('div', { class:'ibody' }, body));
}

function renderSecrets(){
  const pane = $('#paneSecrets');
  if (!cache.secrets.length){
    pane.replaceChildren(el('div', { class:'empty' },
      el('div', { class:'big', text:'🔑' }), 'No secrets in this domain yet.', el('br'),
      'Use ', el('b', { text:'＋ New secret' }), ' to add one.'));
    return;
  }
  pane.replaceChildren(...cache.secrets.map(r => {
    const kind = r.external ? 'external' : 'server';
    const status = r.exhausted_at ? 'exhausted' : 'active';
    const reveal = el('div', { class:'reveal' });
    const reads = num(r.read_count || 0) + (r.flags && r.flags.max_reads != null ? ' / ' + num(r.flags.max_reads) : '');
    return itemCard(r.resource_name, r.external ? '🔐' : '🔑',
      [el('span', { class:'badge k-' + kind, text:kind }), el('span', { class:'badge s-' + status, text:status }), ...flagBadges(r)],
      r.updated_at,
      [kv([['id', r.resource_id], ['kind', kind + (r.external ? ' (client-side encrypted)' : '')],
           ['created', fmtDate(r.created_at)], ['updated', fmtDate(r.updated_at)], ['reads', reads]]),
       reveal,
       el('div', { class:'actrow' },
         el('button', { class:'reveal-btn', text:'👁 Reveal value', onclick: ()=> revealSecret(r, reveal) }),
         el('button', { text:'⧉ Copy name', onclick: ()=> navigator.clipboard.writeText(String(r.resource_name)) }),
         el('button', { class:'danger', text:'🗑 Delete', onclick: ()=> deleteSecret(r) }))]);
  }));
  applyFilter();
}

function renderFiles(){
  const pane = $('#paneFiles');
  if (!cache.files.length){
    pane.replaceChildren(el('div', { class:'empty' }, el('div', { class:'big', text:'🗂️' }), 'No files in this domain yet.'));
    return;
  }
  pane.replaceChildren(...cache.files.map(f => {
    const kind = f.external === 'key' ? 'external' : (f.external === 'resident' ? 'resident' : 'server');
    const status = f.exhausted_at ? 'exhausted' : 'active';
    const reads = num(f.read_count || 0) + (f.flags && f.flags.max_reads != null ? ' / ' + num(f.flags.max_reads) : '');
    return itemCard(f.name, '📄',
      [el('span', { class:'badge k-' + kind, text:kind }), el('span', { class:'badge s-' + status, text:status }),
       el('span', { class:'badge', text:fmtSize(f.size) }),
       f.mime_type ? el('span', { class:'badge', text:f.mime_type }) : null, ...flagBadges(f)],
      f.updated_at,
      [kv([['id', f.id], ['owner', f.owner], ['size', fmtSize(f.size) + ' (' + num(f.size) + ' bytes)'],
           ['sha3-256', String(f.content_hash || '').slice(0, 32) + '…'], ['created', fmtDate(f.created_at)], ['reads', reads]]),
       el('div', { class:'actrow' },
         el('button', { text:'⬇ Download (terminal)', onclick: ()=> downloadFile(f) }),
         el('button', { text:'⧉ Copy name', onclick: ()=> navigator.clipboard.writeText(String(f.name)) }))]);
  }));
  applyFilter();
}

function applyFilter(){
  const q = $('#filter').value.trim().toLowerCase();
  const pane = activeTab === 'secrets' ? $('#paneSecrets') : $('#paneFiles');
  pane.querySelectorAll('.item').forEach(card=>{
    const name = (card.dataset.name || '').toLowerCase();
    card.classList.toggle('hidden', !!q && !name.includes(q));
  });
}
$('#filter').addEventListener('input', applyFilter);

// ---- reveal a secret value ----
async function revealSecret(r, box){
  box.replaceChildren(el('div', { class:'loading inline' }, el('span', { class:'spin', text:'▰▰▰' }), ' reading…'));
  try{
    const j = await api('/api/ui/reveal', ctxBody({ name: r.resource_name, external_passphrase: pass.external }));
    if (j.ok){
      const val = el('div', { class:'val', text:j.value });
      const copy = el('button', { class:'copy', text:'⧉ copy', onclick: ()=>{
        navigator.clipboard.writeText(val.textContent).then(()=>{ const o = copy.textContent; copy.textContent = '✓ copied'; setTimeout(()=> copy.textContent = o, 1200); });
      }});
      box.replaceChildren(el('label', { class:'vallabel', text:'value' }), el('div', { class:'secretbox' }, val, copy));
    } else {
      const stderr = String(j.stderr || j.error || '').trim();
      box.replaceChildren(el('div', { class:'revealerr', text:'✗ ' + (stderr || 'could not reveal') }));
      maybePromptPassphrase(stderr);
    }
  }catch(e){ box.replaceChildren(el('div', { class:'revealerr', text:'✗ ' + String(e) })); }
}
function deleteSecret(r){
  const name = String(r.resource_name);
  if (!confirm(`Delete secret "${name}"? This cannot be undone.`)) return;
  // route through the terminal command so audit + ACL behave identically;
  // `--` keeps a name that starts with `-` a name
  runDashCmd(`rm -y -- ${shq(name)}`).then(()=>loadSecrets()).catch(()=>{});
}
// Prefill a download into a plain local file name: the console only writes
// relative paths inside its working directory.
function downloadFile(f){
  const name = String(f.name);
  const local = name.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').replace(/^[. ]+/, '_') || 'download';
  setView('term');
  inp.value = `file get -- ${shq(name)} ${shq(local)}`;
  inp.focus();
}
// Quote for the console tokenizer (POSIX-style single quotes).
function shq(s){ s = String(s); return (s === '' || /[^\w.\-\/@=]/.test(s)) ? `'${s.replace(/'/g,"'\\''")}'` : s; }

// run a command silently with current ctx (used by dashboard delete / put).
// `extPass`, when given, overrides the session external passphrase for this one
// call — it goes to the child via env ($BLACKBOOK_EXTERNAL_PASSPHRASE), never
// on argv, so a new external-passphrase secret can be sealed without exposure.
function runDashCmd(line, extPass){
  return runLine(ctxPrefix(true) + line, extPass);
}

$('#refreshBtn').addEventListener('click', ()=> loadDashboard());

// ---- new secret modal (full `put` surface) ----
function putReset(){
  $('#put_name').value = ''; $('#put_value').value = '';
  $('#put_enc').value = 'server'; $('#put_pp').value = '';
  ['put_overwrite','put_immutable','put_mfa','put_dor','put_ror','put_preserve']
    .forEach(id=>$('#'+id).checked = false);
  $('#put_maxreads').value = ''; $('#put_quorum').value = ''; $('#put_sigs').value = '';
  syncEnc();
  $('#putErr').classList.add('hidden');
}
// Reflect the encryption choice: show the passphrase field for passphrase mode,
// and disable rotate-on-read for any client-side mode (the server can't re-key
// what it can't read — the CLI rejects the combo).
function syncEnc(){
  const enc = $('#put_enc').value;
  $('#put_pp_wrap').classList.toggle('hidden', enc !== 'passphrase');
  const external = enc !== 'server';
  const ror = $('#put_ror');
  ror.disabled = external;
  if (external) ror.checked = false;
}
$('#put_enc').addEventListener('change', syncEnc);

$('#newSecret').addEventListener('click', ()=>{
  $('#putDomain').textContent = ctx.domain || 'default';
  putReset();
  $('#putModal').classList.add('show'); $('#put_name').focus();
});
$('#putCancel').addEventListener('click', ()=> $('#putModal').classList.remove('show'));
$('#putModal').addEventListener('click', e=>{ if (e.target === $('#putModal')) $('#putModal').classList.remove('show'); });

$('#putSave').addEventListener('click', async ()=>{
  const name = $('#put_name').value.trim();
  const val  = $('#put_value').value;
  const enc  = $('#put_enc').value;
  const pp   = $('#put_pp').value;
  const maxreads = $('#put_maxreads').value.trim();
  const quorum   = $('#put_quorum').value.trim();
  const sigs     = $('#put_sigs').value.trim().replace(/\s*,\s*/g, ',').replace(/^,|,$/g,'');

  if (!name){ showPutErr('name is required'); return; }
  if (val === ''){ showPutErr('value is required'); return; }
  if (enc === 'passphrase' && !pp){ showPutErr('an external passphrase is required for passphrase encryption'); return; }
  if (quorum && !sigs){ showPutErr('signatories are required when a quorum is set'); return; }

  let line = 'put';
  if (enc === 'managed')          line += ' --external-key';
  else if (enc === 'passphrase')  line += ' --external-passphrase-env';   // value via env, not argv
  if ($('#put_overwrite').checked) line += ' --overwrite';
  if ($('#put_immutable').checked) line += ' --no-overwrite';
  if ($('#put_mfa').checked)       line += ' --mfa-required';
  if ($('#put_dor').checked)       line += ' --delete-on-read';
  if ($('#put_ror').checked)       line += ' --rotate-on-read';
  if ($('#put_preserve').checked)  line += ' --preserve-on-cleanup';
  if (maxreads) line += ` --max-reads ${shq(maxreads)}`;
  if (quorum)   line += ` --quorum ${shq(quorum)} --signatories ${shq(sigs)}`;
  // `--` so a name or value that starts with `-` isn't read as a flag
  line += ` -- ${shq(name)} ${shq(val)}`;

  $('#putSave').textContent = 'storing…';
  let j;
  try { j = await runDashCmd(line, enc === 'passphrase' ? pp : null); }
  catch(e){ j = { ok:false, stderr:String(e) }; }
  $('#putSave').textContent = 'store secret';
  if (j.ok){ $('#putModal').classList.remove('show'); loadSecrets(); }
  else { showPutErr(String(j.stderr || 'failed').trim()); maybePromptPassphrase(j.stderr); }
});
function showPutErr(m){ const e = $('#putErr'); e.textContent = '✗ ' + m; e.classList.remove('hidden'); }

// ===========================================================================
//  TERMINAL
// ===========================================================================
function row(cls, ...kids){
  const d = el('div', { class:'row ' + (cls || '') }, kids);
  out.append(d); out.scrollTop = out.scrollHeight; return d;
}
function line(text, cls){ return row(cls, String(text)); }

const TAG_RE = /\[(?:external|resident)[^\]]*\]/g;
// One output line as text, with `[external …]` / `[resident …]` tags tinted.
function tinted(ln){
  const parts = [];
  let last = 0;
  for (const m of ln.matchAll(TAG_RE)){
    if (m.index > last) parts.push(ln.slice(last, m.index));
    parts.push(el('span', { class:'tag', text:m[0] }));
    last = m.index + m[0].length;
  }
  if (last < ln.length) parts.push(ln.slice(last));
  return parts.length ? parts : [' '];
}
function paint(text, stream){
  String(text).split('\n').forEach((ln, i, arr) => {
    if (i === arr.length-1 && ln === '') return;
    let cls = stream === 'err' ? 'err' : '';
    if (!cls){
      if (/^─+|^-{6,}/.test(ln)) cls = 'sep';
      else if (/\b(stored|updated|deleted|granted|registered|uploaded|unlocked|Logged in|approved|revoked|added|created|ok)\b/i.test(ln)) cls = 'ok';
      else if (/\b(Error|error|denied|forbidden|failed|invalid|not permitted|exhausted|refused)\b/.test(ln)) cls = 'err';
      else if (/^(NAME|CLIENT|ID|VERB|Global|Verb)\b/.test(ln) || /\bRULES\b|\bSTATUS\b|\bKIND\b/.test(ln)) cls = 'info';
      else if (/Blackbook|web console/i.test(ln)) cls = 'banner';
    }
    row(cls, tinted(ln));
  });
}
async function execute(raw){
  const cmd = raw.trim();
  if (!cmd) return;
  if (busy) return;
  if (cmd === 'clear'){ out.replaceChildren(); inp.value = ''; clearCompl(); return; }
  cmdHistory.unshift(cmd); hpos = -1;
  row('cmd', el('span', { class:'ps', text:'bbk ❯ ' }), cmd);
  inp.value = ''; clearCompl();
  busy = true;
  const sp = row('', el('span', { class:'spin', text:'▰▰▰' }), ' ', el('span', { class:'muted', text:'running…' }));
  try{
    const j = await runLine(cmd);
    sp.remove();
    if (j.stdout) paint(j.stdout, 'out');
    if (j.stderr) paint(j.stderr, 'err');
    if (!j.stdout && !j.stderr) line(j.ok ? '✓ done' : ('✗ exit ' + j.code), j.ok ? 'ok' : 'err');
    if (!j.ok) maybePromptPassphrase(j.stderr);
  }catch(e){ sp.remove(); line('✗ ' + e, 'err'); }
  busy = false; inp.focus();
}
async function refreshCompl(){
  const v = inp.value;
  if (!v.trim()){ clearCompl(); return; }
  try{
    const j = await api('/complete', { line: v });
    comp = (j.candidates || []).slice(0, 14); comSel = -1; renderCompl();
  }catch(e){ clearCompl(); }
}
function renderCompl(){
  compl.replaceChildren(...comp.map((c, i) =>
    el('span', { class: i === comSel ? 'sel' : null, text:c, onclick: ()=> applyCompl(c) })));
}
function clearCompl(){ comp = []; comSel = -1; compl.replaceChildren(); }
function applyCompl(c){
  const v = inp.value; const parts = v.split(/(\s+)/);
  if (/\s$/.test(v) || v === ''){ inp.value = v + c + ' '; }
  else { parts[parts.length-1] = c; inp.value = parts.join('') + ' '; }
  clearCompl(); inp.focus();
}
inp.addEventListener('keydown', e=>{
  if (e.key === 'Enter'){ e.preventDefault(); execute(inp.value); }
  else if (e.key === 'Tab'){
    e.preventDefault();
    if (comp.length === 0){ refreshCompl(); return; }
    if (comp.length === 1){ applyCompl(comp[0]); return; }
    comSel = (comSel+1) % comp.length; renderCompl();
  }
  else if (e.key === 'ArrowUp'){
    if (comp.length && comSel > 0){ e.preventDefault(); comSel--; renderCompl(); return; }
    e.preventDefault();
    if (hpos < cmdHistory.length-1){ hpos++; inp.value = cmdHistory[hpos]; }
  }
  else if (e.key === 'ArrowDown'){
    if (comp.length){ e.preventDefault(); comSel = Math.min(comSel+1, comp.length-1); renderCompl(); return; }
    e.preventDefault();
    if (hpos > 0){ hpos--; inp.value = cmdHistory[hpos]; } else { hpos = -1; inp.value = ''; }
  }
  else { clearCompl(); }
});
let liveTimer = null;
inp.addEventListener('input', ()=>{ clearTimeout(liveTimer); liveTimer = setTimeout(refreshCompl, 140); });
$('#runbtn').addEventListener('click', ()=> execute(inp.value));

// ===========================================================================
//  COMMAND PALETTE (⌘K / Ctrl-K). Fed by the live clap command tree
//  (/api/ui/commands), so it never drifts from the CLI.
// ===========================================================================
let palCommands = [];   // full catalog {path, about, leaf, group}
let palFiltered = [];   // current filtered view
let palSel = 0;

async function loadCommands(){
  try{
    const j = await api('/api/ui/commands');
    palCommands = j.commands || [];
  }catch(e){ palCommands = []; }
}

// subsequence fuzzy score; -1 = no match, higher = better (contiguity bonus)
function fuzzy(q, s){
  if (!q) return 0;
  q = q.toLowerCase(); s = (s || '').toLowerCase();
  let qi = 0, score = 0, last = -2;
  for (let i = 0; i < s.length && qi < q.length; i++){
    if (s[i] === q[qi]){ score += (i === last+1 ? 3 : 1) + (i === 0 ? 2 : 0); last = i; qi++; }
  }
  return qi === q.length ? score : -1;
}

function renderPalette(){
  const q = $('#palInput').value.trim();
  if (!q){
    palFiltered = palCommands.slice();
  } else {
    palFiltered = palCommands
      .map(c=>{
        const sp = fuzzy(q, c.path), sa = fuzzy(q, c.about);
        const score = (sp < 0 && sa < 0) ? -1 : Math.max(sp*4, sa);  // weight path matches
        return {c, score};
      })
      .filter(x=>x.score >= 0)
      .sort((a,b)=> b.score - a.score)
      .map(x=>x.c);
  }
  if (palSel >= palFiltered.length) palSel = palFiltered.length-1;
  if (palSel < 0) palSel = 0;
  const list = $('#palList');
  if (!palFiltered.length){ list.replaceChildren(el('div', { class:'pal-empty', text:'no commands match' })); return; }
  list.replaceChildren(...palFiltered.map((c, i) =>
    el('div', { class:'pal-item' + (i === palSel ? ' sel' : ''), dataset:{ i: String(i) } },
      el('span', { class:'pal-path', text:c.path }),
      el('span', { class:'pal-about', text:c.about }),
      c.leaf ? null : el('span', { class:'pal-grp', text:'group' }))));
  const sel = list.querySelector('.pal-item.sel');
  if (sel) sel.scrollIntoView({block:'nearest'});
}

async function openPalette(){
  if (!palCommands.length) await loadCommands();
  $('#paletteModal').classList.add('show');
  $('#palInput').value = ''; palSel = 0; renderPalette();
  $('#palInput').focus();
}
function closePalette(){ $('#paletteModal').classList.remove('show'); inp.focus(); }

// Choosing a command drops it into the terminal input (it never auto-runs, so
// you can review/edit args first), switches to the terminal, and immediately
// surfaces the next tokens via tab-completion.
function choosePalette(i){
  const c = palFiltered[i];
  if (!c) return;
  closePalette();
  setView('term');
  inp.value = c.path + ' ';
  inp.focus();
  refreshCompl();
}

$('#palBtn').addEventListener('click', openPalette);
$('#palInput').addEventListener('input', ()=>{ palSel = 0; renderPalette(); });
$('#palInput').addEventListener('keydown', e=>{
  if (e.key === 'ArrowDown'){ e.preventDefault(); palSel = Math.min(palSel+1, palFiltered.length-1); renderPalette(); }
  else if (e.key === 'ArrowUp'){ e.preventDefault(); palSel = Math.max(palSel-1, 0); renderPalette(); }
  else if (e.key === 'Enter'){ e.preventDefault(); choosePalette(palSel); }
  else if (e.key === 'Escape'){ e.preventDefault(); closePalette(); }
});
$('#palList').addEventListener('click', e=>{
  const item = e.target.closest('.pal-item');
  if (item) choosePalette(+item.dataset.i);
});
$('#paletteModal').addEventListener('click', e=>{ if (e.target === $('#paletteModal')) closePalette(); });

// Global ⌘K / Ctrl-K opens the palette from anywhere (incl. the dashboard).
document.addEventListener('keydown', e=>{
  if ((e.metaKey || e.ctrlKey) && (e.key === 'k' || e.key === 'K')){
    e.preventDefault();
    if ($('#paletteModal').classList.contains('show')) closePalette(); else openPalette();
  }
});

// ===========================================================================
//  PASSPHRASE MODAL (shared)
// ===========================================================================
function openPassModal(focus){
  $('#pp_profile').value = pass.profile; $('#pp_external').value = pass.external;
  $('#modal').classList.add('show');
  $(focus === 'external' ? '#pp_external' : '#pp_profile').focus();
}
$('#lockbtn').addEventListener('click', ()=>openPassModal('profile'));
$('#ppcancel').addEventListener('click', ()=>$('#modal').classList.remove('show'));
$('#ppsave').addEventListener('click', ()=>{
  pass.profile = $('#pp_profile').value; pass.external = $('#pp_external').value;
  $('#pp_profile').value = ''; $('#pp_external').value = '';
  $('#modal').classList.remove('show'); updateLock(); refreshStatus();
  if ($('#dash').classList.contains('on')) loadDashboard();
});
$('#modal').addEventListener('click', e=>{ if (e.target === $('#modal')) $('#modal').classList.remove('show'); });
function updateLock(){ $('#lockbtn').textContent = (pass.profile || pass.external) ? '🔓 passphrases set' : '🔑 passphrases'; }

function maybePromptPassphrase(stderr){
  const s = String(stderr || '').toLowerCase();
  const needProfile  = /profile passphrase required|set \$blackbook_passphrase|this profile is encrypted/.test(s);
  const needExternal = /external passphrase required|set \$blackbook_external_passphrase|passphrase-sealed/.test(s);
  if (!needProfile && !needExternal) return false;
  const which = needExternal && !needProfile ? 'external' : 'profile';
  setTimeout(()=>openPassModal(which), 250);
  return true;
}

// ===========================================================================
//  STATUS
// ===========================================================================
async function refreshStatus(){
  if (!readToken()) return;
  try{
    const j = await runLine(ctxPrefix(false) + 'whoami');
    const pill = $('#status'), txt = $('#statustxt');
    if (j.ok && /auth:/.test(j.stdout)){
      const m = j.stdout.match(/^(\S+)\s*\(([^)]+)\)/);
      pill.className = 'pill on'; txt.textContent = m ? (m[1] + ' · ' + m[2]) : 'connected';
    } else { pill.className = 'pill off'; txt.textContent = 'locked / not logged in'; }
  }catch(e){ $('#status').className = 'pill off'; $('#statustxt').textContent = 'offline'; }
}

// ===========================================================================
//  BOOT
// ===========================================================================
row('banner', '  🕮  ', el('span', { class:'banner', text:'Blackbook' }),
    el('span', { class:'muted', text:' console — Dashboard for everyday use, Terminal for the full CLI.' }));
row('', el('span', { class:'muted', text:'  Try ' }), el('span', { class:'ok', text:'ls' }),
    el('span', { class:'muted', text:', ' }), el('span', { class:'ok', text:'whoami' }),
    el('span', { class:'muted', text:', or ' }), el('span', { class:'ok', text:'--help' }),
    el('span', { class:'muted', text:'.' }));
row('', ' ');

(async function boot(){
  takeTokenFromUrl();
  if (!readToken()) await needToken();
  await loadProfiles();
  await loadDomains();
  updateLock();
  loadCommands();      // preload the palette catalog (non-blocking)
  refreshStatus();
  loadDashboard();
  setInterval(refreshStatus, 15000);
})();
