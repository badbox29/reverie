/* Reverie — app logic
 *
 * Data lives in one document per account, mirrored in localStorage and synced
 * (encrypted) to the Worker. Every push pulls and merges first, so a device
 * that fell behind can't write old data over newer data. A memory's words and
 * its state (fading, who it's shared with) merge separately, and removals
 * travel as tombstones. Guests never sync: everything stays in this browser.
 */
'use strict';

const APP_VERSION         = '1.1.0';

// Every key starts with "reverie_": several apps share one github.io origin,
// and auth.js's guest reset clears keys by this prefix.
const STORAGE_KEY         = 'reverie_data';
const STORAGE_AUTH_KEY    = 'reverie_google_id_token';
const STORAGE_DISMISS_KEY = 'reverie_token_upgrade_dismissed';
const STORAGE_WRITE_KEY   = 'reverie_write_key';
const DIRTY_KEY           = 'reverie_dirty';
const SEEN_KEY            = 'reverie_seen';
const DRAFT_KEY           = 'reverie_draft';
const HMAC_SALT           = 'reverie-hmac-v1';   // must match worker.js

const SYNC_INTERVAL_MS    = 5 * 60_000;
const PUSH_DEBOUNCE_MS    = 1200;
const FOREGROUND_PULL_MS  = 30_000;
const TOMBSTONE_DAYS      = 180;
const FADE_DAYS           = 30;
const MAX_TEXT            = 500;
// Device/account fields: never merged from the server, never inside the
// encrypted payload. The token in particular is never uploaded.
const LOCAL_FIELDS        = ['authMethod', 'userToken', 'workerUrl', 'linkedGoogle'];

// ── Small helpers ─────────────────────────────────────────────────
const $   = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
const newId = () => Date.now().toString(36) + [...crypto.getRandomValues(new Uint8Array(8))].map(b => (b % 36).toString(36)).join('');
const cleanName = s => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, 40);
const cleanText = s => String(s ?? '').replace(/\r\n?/g, '\n').replace(/\n{3,}/g, '\n\n').trim().slice(0, MAX_TEXT);
const fmt     = t => new Date(t).toLocaleString(undefined, { weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
const fmtDay  = t => new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
// Same text for the same content, whatever order the keys were added in.
const stable = v => JSON.stringify(v, (k, x) => isObj(x) ? Object.fromEntries(Object.keys(x).sort().map(n => [n, x[n]])) : x);

const ls = {
  get(k)    { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : null; } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch { return false; } },
  remove(k) { try { localStorage.removeItem(k); } catch {} },
};

// ── State ─────────────────────────────────────────────────────────
const App = {
  data: null,
  pendingWorker: '',        // Worker URL typed in the wizard, before an account exists
  syncState: null,          // null | 'busy' | 'ok' | 'push-failed' | 'session-expired' | 'offline' | 'locked'
  syncing: null,
  again: false,
  failures: 0,
  lastSyncAt: 0,
  lastSyncMsg: '',
  syncTimer: null,
  debounce: null,
  authPromptOpen: false,
  storageBlocked: false,
  e2e: { mode: null, remote: null, dismissed: false, overwriteKeyId: null },
};

// ── Data shape ────────────────────────────────────────────────────
// memories: { [id]: { id, text, rev, createdAt, updatedAt,
//                     with?: [personId], sent?: { [personId]: rev },   (mine)
//                     from?: personId, fromName?,                      (shared with me)
//                     fadeAt? } }
//   rev       — when the words last changed;  updatedAt — when anything else did
//   fadeAt    — when it was deleted; gone for good FADE_DAYS later
// tombstones: { [id]: time }
// people, invites, identity — see js/people.js
function defaultData() {
  return {
    authMethod: null,
    userToken: Auth.generateToken(),
    workerUrl: '',
    me: { name: '', updatedAt: 0 },
    memories: {}, tombstones: {}, people: {}, invites: {},
    identity: null,
    notify: { on: false, topic: '', names: true, updatedAt: 0 },
    lastModified: Date.now(),
  };
}

function mergeData(raw) {
  const d = defaultData();
  if (!isObj(raw)) return d;
  // An encrypted envelope can't be read here; the sync opens it.
  if (raw.format === E2E_FORMAT) return { ...d, authMethod: raw.authMethod || d.authMethod };
  const out = { ...d, ...raw };
  for (const k of ['me', 'memories', 'tombstones', 'people', 'invites', 'notify']) if (!isObj(out[k])) out[k] = d[k];
  return out;
}

const myName = () => App.data?.me?.name || '';
function setMyName(name) {
  App.data.me = { name: cleanName(name), updatedAt: Date.now() };
}

// ── Merging ───────────────────────────────────────────────────────
// Later wins; a tie is broken the same way on every device.
const later = (a, b, k) => {
  const x = a[k] || 0, y = b[k] || 0;
  return x !== y ? (x > y ? a : b) : (stable(a) >= stable(b) ? a : b);
};

function mergeMemory(a, b) {
  if (!a || !b) return a || b;
  const words = later(a, b, 'rev'), state = later(a, b, 'updatedAt');
  const out = { ...state, text: words.text, rev: words.rev };
  const sent = { ...a.sent };
  for (const [p, r] of Object.entries(b.sent || {})) sent[p] = Math.max(sent[p] || 0, r);
  if (Object.keys(sent).length) out.sent = sent;
  return out;
}

function mergeMap(a = {}, b = {}, pick) {
  const out = {};
  for (const id of new Set([...Object.keys(a), ...Object.keys(b)])) out[id] = a[id] && b[id] ? pick(a[id], b[id]) : (a[id] || b[id]);
  return out;
}

// A memory survives a tombstone only if it was touched afterwards, which is
// how Undo brings one back. Tombstones for memories other people shared are
// kept for good, so an old edit of theirs can't revive one.
function mergeCollections(a, b) {
  const cutoff = Date.now() - TOMBSTONE_DAYS * 864e5;
  const tombstones = {};
  for (const src of [a.tombstones || {}, b.tombstones || {}]) {
    for (const [id, t] of Object.entries(src)) {
      if ((t > cutoff || id.includes('.')) && t > (tombstones[id] || 0)) tombstones[id] = t;
    }
  }
  const memories = mergeMap(a.memories, b.memories, mergeMemory);
  for (const [id, m] of Object.entries(memories)) {
    if (!tombstones[id]) continue;
    if (tombstones[id] >= (m.updatedAt || 0)) delete memories[id];
    else delete tombstones[id];
  }
  const expired = Date.now() - 2 * INVITE_DAYS * 864e5;
  const invites = mergeMap(a.invites, b.invites, (x, y) => x.done ? x : y);
  for (const [id, v] of Object.entries(invites)) if (v.createdAt < expired) delete invites[id];
  const ids = [a.identity, b.identity].filter(Boolean)
    .sort((x, y) => x.createdAt - y.createdAt || (x.pid < y.pid ? -1 : 1));
  return {
    memories, tombstones, invites,
    people: mergeMap(a.people, b.people, (x, y) => later(x, y, 'updatedAt')),
    me: later(a.me || {}, b.me || {}, 'updatedAt'),
    notify: later(a.notify || {}, b.notify || {}, 'updatedAt'),
    identity: ids[0] || null,
  };
}

// Remote copy into this device. Account/device fields always stay local.
function mergeProfiles(local, remote) {
  const out = mergeData(remote);
  for (const k of LOCAL_FIELDS) if (k in local) out[k] = local[k];
  Object.assign(out, mergeCollections(local, out));
  out.lastModified = Math.max(local.lastModified || 0, remote?.lastModified || 0);
  return out;
}

const signature = d => stable([d.memories, d.tombstones, d.people, d.invites, d.me, d.notify, d.identity?.pid || null]);

// ── Local persistence ─────────────────────────────────────────────
function saveLocal() {
  // Guests have no Worker, whatever else happens.
  if (isGuest()) App.data.workerUrl = '';
  try {
    const json = JSON.stringify(App.data);
    localStorage.setItem(STORAGE_KEY, json);
    if (localStorage.getItem(STORAGE_KEY)?.length !== json.length) throw new Error('write did not persist');
    if (App.storageBlocked) { App.storageBlocked = false; renderBanner(); }
    return true;
  } catch (e) {
    console.error('[Reverie] saveLocal failed:', e);
    App.storageBlocked = true;
    renderBanner();
    return false;
  }
}

// Durable "this device has work the Worker hasn't got" flag. `seq` lets a push
// clear it only if nothing changed while the push was in flight.
function markDirty() {
  const cur = ls.get(DIRTY_KEY);
  ls.set(DIRTY_KEY, { dirty: true, seq: (cur?.seq || 0) + 1 });
}
const dirtySeq = () => ls.get(DIRTY_KEY)?.seq || 0;
const isDirty  = () => !!ls.get(DIRTY_KEY)?.dirty;
function clearDirty(ifSeq) {
  const cur = ls.get(DIRTY_KEY);
  if (ifSeq !== undefined && cur?.dirty && (cur.seq || 0) !== ifSeq) return false;
  ls.set(DIRTY_KEY, { dirty: false, seq: cur?.seq || 0 });
  return true;
}

// Every user edit funnels through here.
function changed() {
  App.data.lastModified = Date.now();
  if (!isGuest()) markDirty();
  const ok = saveLocal();
  render();
  scheduleSync();
  return ok;
}

// ── Memories ──────────────────────────────────────────────────────
const all    = () => Object.values(App.data?.memories || {});
const held   = () => all().filter(m => !m.fadeAt);
const stamp  = m => Math.max(Date.now(), (m?.updatedAt || 0) + 1, (m?.rev || 0) + 1);

function putMemory(m) {
  App.data.memories[m.id] = m;
  delete App.data.tombstones[m.id];
  return changed();
}
// Deleting starts the fade. fadeAt === updatedAt, so any later touch on
// another device ("Hold on to it") outranks the eventual tombstone.
function letFade(id) {
  const m = App.data.memories[id], t = stamp(m);
  putMemory({ ...m, fadeAt: t, updatedAt: t });
}
function holdOn(id) {
  const { fadeAt, ...m } = App.data.memories[id];
  putMemory({ ...m, updatedAt: stamp(m) });
}
function forgetNow(id) {
  const m = App.data.memories[id];
  delete App.data.memories[id];
  App.data.tombstones[id] = stamp(m);
  changed();
}
const fadeProgress = m => m.fadeAt ? Math.min(1, Math.max(0, (Date.now() - m.fadeAt) / (FADE_DAYS * 864e5))) : 0;
function fadeLabel(m) {
  const d = Math.ceil(FADE_DAYS * (1 - fadeProgress(m)));
  return d <= 1 ? 'Gone tomorrow' : `Fading, ${d} days left`;
}
// Clear memories that have finished fading.
function sweep() {
  let n = 0;
  for (const m of all()) {
    if (fadeProgress(m) < 1) continue;
    delete App.data.memories[m.id];
    App.data.tombstones[m.id] = m.updatedAt;
    n++;
  }
  if (n) { if (!isGuest()) markDirty(); saveLocal(); }
  return n;
}

// ── Colour ────────────────────────────────────────────────────────
// Each palette: two gradient ends, a glow, and the ink that reads on all
// three. A memory's palette and light direction come from its id, so it
// always looks the same — for the person it's shared with, too.
const PALETTES = [
  // light
  ['#f7c9a9', '#f3a6a0', '#ffe3b8', '#3d1a24'],   // first light
  ['#bcd9e2', '#8fb9cf', '#e6efe4', '#0f2c3d'],   // rain on the beach
  ['#e9d8f0', '#b9b5e6', '#fbe3e6', '#2a2150'],   // lilac by the gate
  ['#cfe3b4', '#93c39d', '#f3efb8', '#12331f'],   // long grass
  ['#ffd98a', '#f6ab6c', '#fff0bd', '#43210a'],   // porch light
  ['#f6bfd0', '#e79ab9', '#ffdcd2', '#471431'],   // peonies
  ['#b9e4d8', '#7fc4c5', '#e9f3cf', '#0a3336'],   // tide pool
  ['#e2d3c1', '#c4a99a', '#f5e9d8', '#38231c'],   // old photographs
  // deep
  ['#1d3557', '#3f3a78', '#2f6382', '#f3ecff'],   // drive home at night
  ['#5a1f3d', '#93344a', '#7a2f63', '#ffe9df'],   // last of the wine
  ['#12403f', '#1f5f57', '#2b6a49', '#e9f7e4'],   // under the pines
  ['#40246b', '#7a3277', '#553a92', '#fdeaf6'],   // fairground
  ['#7a3318', '#9c4a1c', '#8a3b3a', '#fff0dc'],   // campfire
  ['#20294f', '#2c5378', '#474a86', '#eaf3ff'],   // storm coming in
  ['#54313a', '#6e4a3c', '#7a4650', '#fdeee4'],   // leaves in October
  ['#0f3d5c', '#17607a', '#2a5b8c', '#e8f7fb'],   // deep end
];
const LIGHT = 8;
const LOOK_KEY = 'reverie-look-colors', MODE_KEY = 'reverie-look-mode';

function hash32(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  h ^= h >>> 15; h = Math.imul(h, 2246822507); h ^= h >>> 13;
  return h >>> 0;
}
const paletteOf = id => hash32(id.split('.').pop()) % PALETTES.length;

// An id for a new memory, chosen so its color differs from the latest few.
function freshId() {
  const recent = all().sort((a, b) => b.createdAt - a.createdAt).slice(0, 5).map(m => paletteOf(m.id));
  let id = newId();
  for (let i = 0; i < 40 && recent.includes(paletteOf(id)); i++) id = newId();
  return id;
}
function colorsFor(id) {
  const h   = hash32(id.split('.').pop());     // the part both people have
  const set = document.documentElement.dataset.colors;
  const i   = set === 'light' ? h % LIGHT : set === 'deep' ? LIGHT + h % (PALETTES.length - LIGHT) : h % PALETTES.length;
  const [a, b, glow, ink] = PALETTES[i];
  const x = 10 + (h >>> 8) % 80, y = 5 + (h >>> 15) % 60, angle = 120 + (h >>> 21) % 120;
  return { a, b, ink, bg: `radial-gradient(120% 90% at ${x}% ${y}%, ${glow} 0%, transparent 62%), linear-gradient(${angle}deg, ${a}, ${b})` };
}

// ── The memory on screen ──────────────────────────────────────────
// Front picks at random from the half you've gone longest without seeing, and
// anything new comes first.
const View = { name: 'front', id: null, front: null, filter: 'all', painted: null };

function pickFront() {
  const seen = ls.get(SEEN_KEY) || {};
  const pool = held().filter(m => m.id !== View.front);
  if (!pool.length) return held()[0]?.id || null;
  const unseen = pool.filter(m => !seen[m.id]);
  if (unseen.length) return unseen[Math.floor(Math.random() * unseen.length)].id;
  pool.sort((a, b) => seen[a.id] - seen[b.id]);
  return pool[Math.floor(Math.random() * Math.ceil(pool.length / 2))].id;
}
function markSeen(id) {
  const seen = ls.get(SEEN_KEY) || {}, out = {};
  for (const k of Object.keys(seen)) if (App.data.memories[k]) out[k] = seen[k];
  out[id] = Date.now();
  ls.set(SEEN_KEY, out);
}
function nextMemory() {
  if (held().length < 2) return;
  View.front = pickFront();
  render();
}

// Largest size at which the words fit the space.
function fitText() {
  const el = $('words'), box = $('stage');
  if (!box.clientHeight) return;
  const pad = getComputedStyle(box);
  const h = box.clientHeight - parseFloat(pad.paddingTop) - parseFloat(pad.paddingBottom) - $('credit').offsetHeight;
  el.style.overflowWrap = 'normal';
  let lo = 20, hi = Math.min(132, Math.max(44, innerWidth * 0.17));
  while (hi - lo > 1) {
    const mid = (lo + hi) / 2;
    el.style.fontSize = mid + 'px';
    if (el.offsetHeight <= h && el.scrollWidth <= el.clientWidth + 1) lo = mid; else hi = mid;
  }
  el.style.fontSize = Math.floor(lo) + 'px';
  el.style.overflowWrap = 'anywhere';
}

function paint(m) {
  const key = (m ? m.id : 'empty') + (document.documentElement.dataset.colors || '') + '|' + (m?.fadeAt || '');
  const c = colorsFor(m ? m.id : 'reverie-start');
  if (key !== View.painted) {
    View.painted = key;
    const [on, off] = $('sky-a').classList.contains('on') ? [$('sky-b'), $('sky-a')] : [$('sky-a'), $('sky-b')];
    on.style.background = c.bg;
    on.style.filter = m?.fadeAt ? `saturate(${(1 - fadeProgress(m) * 0.9).toFixed(2)})` : '';
    on.classList.add('on'); off.classList.remove('on');
    const s = $('scene').style;
    s.setProperty('--mem-ink', c.ink);
    s.setProperty('--mem-base', c.a);
    $('words').classList.remove('arrive'); void $('words').offsetWidth; $('words').classList.add('arrive');
    document.querySelector('meta[name=theme-color]').content = c.a;
  }
}

function creditFor(m, detailed) {
  if (m.from) return `from ${App.data.people[m.from]?.name || m.fromName}${detailed ? `, ${fmtDay(m.createdAt)}` : ''}`;
  if (!detailed) return '';
  const names = (m.with || []).map(People.name);
  return names.length ? `${fmtDay(m.createdAt)}, shared with ${names.join(' and ')}` : fmtDay(m.createdAt);
}

// ── Rendering ─────────────────────────────────────────────────────
function render() {
  if (!App.data) return;
  sweep();
  const isList = View.name === 'remember';
  if (View.name === 'memory' && !App.data.memories[View.id]) { View.name = 'front'; }
  if (!App.data.memories[View.front] || App.data.memories[View.front].fadeAt) View.front = pickFront();

  document.body.dataset.view = View.name;
  $('list').hidden = !isList;
  $('scene').hidden = isList;
  if (isList) { renderList(); renderBanner(); return; }

  const detail = View.name === 'memory';
  const m = App.data.memories[detail ? View.id : View.front] || null;
  paint(m);
  $('words').textContent = m ? m.text : 'Your first memory goes here.';
  $('credit').textContent = m ? creditFor(m, detail) : 'A few words are enough to bring it back.';
  $('words').style.opacity = m?.fadeAt ? (1 - fadeProgress(m) * 0.45).toFixed(2) : '';
  $('front-bar').hidden = detail;
  $('detail-bar').hidden = !detail;
  $('back').hidden = !detail;
  $('btnSettings').hidden = detail;
  const many = !detail && held().length > 1;
  $('stage').classList.toggle('tappable', many);
  $('stage').tabIndex = many ? 0 : -1;
  if (many) { $('stage').setAttribute('role', 'button'); $('stage').setAttribute('aria-label', `${m.text}. Show another memory`); }
  else { $('stage').removeAttribute('role'); $('stage').removeAttribute('aria-label'); }
  if (detail) {
    const fading = !!m.fadeAt;
    $('fade-note').textContent = fading ? fadeLabel(m) : '';
    $('fade-note').hidden = !fading;
    $('act-edit').hidden = fading || !!m.from;
    $('act-delete').hidden = fading;
    $('act-hold').hidden = $('act-forget').hidden = !fading;
  }
  if (m && !document.hidden) markSeen(m.id);
  fitText();
  renderBanner();
}

function renderList() {
  const shared = all().some(m => m.from);
  if (!shared) View.filter = 'all';
  $('filters').hidden = !shared;
  for (const b of $('filters').children) b.setAttribute('aria-pressed', b.dataset.filter === View.filter);
  const rows = all()
    .filter(m => View.filter === 'all' || (View.filter === 'mine') === !m.from)
    .sort((a, b) => (a.from ? a.updatedAt : a.createdAt) < (b.from ? b.updatedAt : b.createdAt) ? 1 : -1);
  $('bands').innerHTML = rows.map(m => {
    const c = colorsFor(m.id), p = fadeProgress(m);
    const sub = [m.fadeAt ? fadeLabel(m) : '', creditFor(m, true)].filter(Boolean).join(' · ');
    return `<li><button type="button" class="band" data-id="${esc(m.id)}" style="--band-ink:${c.ink}">
      <span class="band-sky" style="background:${c.bg};${m.fadeAt ? `filter:saturate(${(1 - p * 0.9).toFixed(2)})` : ''}"></span>
      <span class="band-words" style="${m.fadeAt ? `opacity:${(1 - p * 0.45).toFixed(2)}` : ''}">${esc(m.text)}</span>
      <span class="band-sub">${esc(sub)}</span></button></li>`;
  }).join('');
  $('list-empty').hidden = !!rows.length;
}

// ── Moving around ─────────────────────────────────────────────────
// Views live in the URL hash and browser history, so the phone's back gesture
// does what the back arrow does.
//   #remember   #m/{id}   #add   #edit/{id}
let depth = 0;
function openView(name, id) {
  const hash = '#' + name + (id ? '/' + encodeURIComponent(id) : '');
  if (location.hash === hash) return;
  history.pushState({ depth: ++depth }, '', hash);
  route();
}
function goBack() {
  if (depth > 0) history.back();
  else { history.replaceState({ depth: 0 }, '', location.pathname + location.search); route(); }
}
function route() {
  let [name, id] = location.hash.slice(1).split('/');
  try { id = id && decodeURIComponent(id); } catch { id = null; }
  const composing = name === 'add' || (name === 'edit' && App.data.memories[id] && !App.data.memories[id].from);
  if (composing) {
    // Opened directly (a home screen shortcut): the front screen sits behind.
    if (name === 'edit') { View.name = 'memory'; View.id = id; }
    render();
    if (!$('modal-entry').classList.contains('open')) openEntry(name === 'edit' ? id : null);
    return;
  }
  if ($('modal-entry').classList.contains('open')) closeEntry();
  if (name === 'remember') View.name = 'remember';
  else if (name === 'm' && App.data.memories[id]) { View.name = 'memory'; View.id = id; }
  else View.name = 'front';
  render();
}
window.addEventListener('popstate', e => {
  if (location.hash.startsWith('#invite=')) { location.reload(); return; }
  depth = e.state?.depth || 0;
  if (App.data) route();
});

// ── Writing one down ──────────────────────────────────────────────
const Entry = { id: null, with: new Set(), saving: false };
function openEntry(id) {
  const m = id ? App.data.memories[id] : null;
  Entry.id = id;
  Entry.with = new Set(m?.with || []);
  $('entry-title').textContent = m ? 'Edit memory' : 'Add a memory';
  $('entry-text').value = m ? m.text : (ls.get(DRAFT_KEY) || '');
  renderEntryPeople();
  updateCount();
  openModal('modal-entry');
  const t = $('entry-text');
  t.focus();
  t.setSelectionRange(t.value.length, t.value.length);
}
function closeEntry() {
  if (!Entry.id) ls.set(DRAFT_KEY, $('entry-text').value);   // closed by accident? it's still here
  closeModal('modal-entry');
}
function renderEntryPeople() {
  const people = People.list().filter(p => !p.gone || Entry.with.has(p.pid));
  const sent = Entry.id ? App.data.memories[Entry.id].sent || {} : {};
  $('entry-people').hidden = !people.length;
  $('entry-chips').innerHTML = people.map(p =>
    `<label class="chip"><input type="checkbox" value="${esc(p.pid)}"${Entry.with.has(p.pid) ? ' checked' : ''}><span>${esc(p.name)}</span></label>`).join('');
  const nobody = $('entry-nobody');
  nobody.hidden = !!people.length;
  nobody.innerHTML = isGuest()
    ? 'Sharing needs an account. You can create one in Settings.'
    : 'To share memories, <button type="button" class="link-btn" id="entry-invite">invite someone</button>';
  $('entry-keep').hidden = !Object.keys(sent).some(p => App.data.people[p]);
}
function updateCount() {
  const n = $('entry-text').value.length;
  $('entry-count').textContent = n > MAX_TEXT - 100 ? `${MAX_TEXT - n} left` : '';
  $('entry-save').disabled = !$('entry-text').value.trim();
}
function saveEntry() {
  const text = cleanText($('entry-text').value);
  if (!text) return;
  const chosen = [...$('entry-chips').querySelectorAll('input:checked')].map(i => i.value);
  let ok;
  if (Entry.id) {
    const m = App.data.memories[Entry.id];
    if (!m) { closeModal('modal-entry'); goBack(); return; }
    const t = stamp(m);
    const next = { ...m, updatedAt: t, with: chosen };
    if (text !== m.text) { next.text = text; next.rev = t; }
    if (!chosen.length) delete next.with;
    ok = putMemory(next);
  } else {
    const t = Date.now(), id = freshId();
    ok = putMemory({ id, text, rev: t, createdAt: t, updatedAt: t, ...(chosen.length ? { with: chosen } : {}) });
    if (ok) { ls.remove(DRAFT_KEY); $('entry-text').value = ''; }
    View.front = id;
  }
  if (!ok) { toast('This browser refused to save. Copy your words somewhere safe.'); return; }
  const names = chosen.map(People.name);
  // Alone, the memory appearing on screen is confirmation enough.
  if (names.length || Entry.id) toast(names.length ? `Saved and shared with ${names.join(' and ')}` : 'Saved');
  goBack();
}

// ── End-to-end encryption ─────────────────────────────────────────
// Everything synced is sealed in the browser with a random data key
// (AES-256-GCM). That key is wrapped with a key derived from the user's
// passphrase (PBKDF2-SHA256, 600k rounds), and the wrapped copy rides along in
// the envelope so any device that knows the passphrase can open it. The
// passphrase never leaves the device; the Worker only ever stores ciphertext.
const E2E_FORMAT     = 'reverie-e2e-v1';
const PBKDF2_ITER    = 600_000;
const DEK_KEY        = 'reverie_dek';
const REG_KEY        = 'reverie_registered';
const MIN_PASSPHRASE = 10;

const te = new TextEncoder(), td = new TextDecoder();
function toB64(buf) {
  const b = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}
const fromB64    = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const randBytes  = n => crypto.getRandomValues(new Uint8Array(n));
const isEnvelope = v => isObj(v) && v.format === E2E_FORMAT;
const getDek     = () => { const d = ls.get(DEK_KEY); return d && d.key && d.keyId ? d : null; };

async function passKey(pass, salt, iter) {
  const km = await crypto.subtle.importKey('raw', te.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter },
    km, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function wrapDataKey(raw, pass) {
  const salt = randBytes(16), iv = randBytes(12);
  const k  = await passKey(pass, salt, PBKDF2_ITER);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('reverie-dek-v1') }, k, raw);
  return { kdf: { name: 'PBKDF2-SHA256', iter: PBKDF2_ITER, salt: toB64(salt) }, wrap: { iv: toB64(iv), ct: toB64(ct) }, wrapAt: Date.now() };
}
async function unwrapDataKey(env, pass) {
  const k = await passKey(pass, fromB64(env.kdf.salt), env.kdf.iter);
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(env.wrap.iv), additionalData: te.encode('reverie-dek-v1') }, k, fromB64(env.wrap.ct)));
}
const dataKey = dek => crypto.subtle.importKey('raw', fromB64(dek.key), 'AES-GCM', false, ['encrypt', 'decrypt']);

function innerData(d) {
  const o = { ...d };
  for (const k of LOCAL_FIELDS) delete o[k];
  return o;
}
async function seal(d, dek) {
  const iv = randBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(E2E_FORMAT) },
    await dataKey(dek), te.encode(JSON.stringify(innerData(d))));
  // Only these fields are readable by the Worker.
  return {
    format: E2E_FORMAT, authMethod: d.authMethod, lastModified: d.lastModified,
    keyId: dek.keyId, wrapAt: dek.wrapAt, kdf: dek.kdf, wrap: dek.wrap,
    data: { iv: toB64(iv), ct: toB64(ct) },
  };
}
async function unseal(env, dek) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(env.data.iv), additionalData: te.encode(E2E_FORMAT) },
    await dataKey(dek), fromB64(env.data.ct));
  return JSON.parse(td.decode(pt));
}

// ── Worker sync ───────────────────────────────────────────────────
const getWorkerUrl = () => (App.pendingWorker || App.data?.workerUrl || '').replace(/\/+$/, '');
const isGuest  = () => !App.data?.authMethod || App.data.authMethod === 'guest';
const isGoogle = () => App.data?.authMethod === 'google';
const isToken  = () => App.data?.authMethod === 'token';
const canSync  = () => !!App.data && !isGuest() && !!getWorkerUrl() && !!App.data.userToken;
const storageId = () => Auth.accountIdFor(App.data.userToken);

// Token accounts register the signing key they derive from the token, once
// per device.
async function ensureRegistered() {
  if (!isToken()) return true;
  const id = await storageId();
  if (ls.get(REG_KEY) === id) return true;
  const r = await Auth.registerToken(App.data.userToken, { base: getWorkerUrl() });
  if (r.status === 410) { handleMigrated(); return false; }
  if (!r.ok) { App.lastSyncMsg = r.error || `register: HTTP ${r.status}`; return false; }
  ls.set(REG_KEY, id);
  return true;
}

// Never uploads anything unencrypted: with no data key yet it does nothing,
// and the next sync asks for a passphrase.
async function pushToWorker() {
  const base = getWorkerUrl(), token = App.data?.userToken;
  if (!base || !token) return { ok: false, status: 0 };
  const dek = getDek();
  if (!dek) return { ok: true, status: 0, deferred: true };
  if (!await ensureRegistered()) return { ok: false, status: 0 };
  try {
    const body    = JSON.stringify(await seal(App.data, dek));
    const headers = await Auth._authHeaders('PUT', token, body);
    const res = await fetch(`${base}/storage/${encodeURIComponent(await storageId())}/profile`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json', ...headers }, body,
    });
    if (res.status === 401 || res.status === 403) { if (isToken()) ls.remove(REG_KEY); handleAuthFailure(); }
    if (res.status === 410) handleMigrated();
    return { ok: res.ok, status: res.status };
  } catch {
    return { ok: false, status: 0 };
  }
}

async function pullFromWorker() {
  const base = getWorkerUrl(), token = App.data?.userToken;
  if (!base || !token) return { ok: false, status: 0 };
  if (!await ensureRegistered()) return { ok: false, status: 0 };
  try {
    const headers = await Auth._authHeaders('GET', token, '');
    const res = await fetch(`${base}/storage/${encodeURIComponent(await storageId())}/profile`, { headers });
    if (res.status === 410) { handleMigrated(); return { ok: false, status: 410 }; }
    if (res.status === 401 || res.status === 403) { if (isToken()) ls.remove(REG_KEY); handleAuthFailure(); }
    if (!res.ok) return { ok: false, status: res.status };
    const j = await res.json();
    return { ok: true, status: res.status, value: j.value ?? j };
  } catch {
    return { ok: false, status: 0 };
  }
}

function applyRemote(remote) {
  const before = signature(App.data);
  App.data = mergeProfiles(App.data, remote);
  saveLocal();
  return signature(App.data) !== before;
}

// Pull → decrypt → merge → collect shared memories → deliver mine → encrypt →
// push → clear the inbox. One sync at a time; requests during a sync queue
// exactly one more.
function syncNow(force = false) {
  if (!canSync()) return Promise.resolve(false);
  if (App.syncing) { App.again = true; return App.syncing; }
  App.syncing = (async () => {
    if (App.syncState !== 'session-expired') setSyncState('busy');
    const seq    = dirtySeq();
    const pulled = await pullFromWorker();
    if (!pulled.ok && pulled.status !== 404) return syncFailed(pulled.status);
    const remote = pulled.ok ? pulled.value : null;
    let mustPush = !remote || force || isDirty(), remoteSig = null, redraw = false;

    if (isEnvelope(remote)) {
      let dek = getDek();
      if (!dek || dek.keyId !== remote.keyId) {
        // "Forgot passphrase → replace synced copy": overwrite, don't open.
        if (dek && App.e2e.overwriteKeyId === remote.keyId) mustPush = true;
        else return needPassphrase('enter', remote);
      } else {
        // The passphrase was changed on another device: adopt the newer wrap.
        if ((remote.wrapAt || 0) > (dek.wrapAt || 0)) {
          dek = { ...dek, kdf: remote.kdf, wrap: remote.wrap, wrapAt: remote.wrapAt };
          ls.set(DEK_KEY, dek);
        }
        let opened;
        try { opened = await unseal(remote, dek); }
        catch { return needPassphrase('enter', remote); }
        remoteSig = signature(mergeData(opened));
        redraw = applyRemote(opened);
        if ((dek.wrapAt || 0) > (remote.wrapAt || 0)) mustPush = true;
      }
    }
    if (!getDek()) return needPassphrase('set');

    sweep();
    if (!App.data.identity) App.data.identity = await newIdentity();
    const beforePeople = signature(App.data);
    const inbox = await collectInbox();
    const moreToSend = await deliverMemories();
    await registerNotify();
    redraw = redraw || signature(App.data) !== beforePeople;
    saveLocal();
    if (redraw) refresh();

    // Also push when the Worker's copy is missing something this device has.
    // That heals the rare case of two devices saving at the same moment.
    if (mustPush || signature(App.data) !== remoteSig) {
      const pushed = await pushToWorker();
      if (!pushed.ok) return syncFailed(pushed.status);
      App.e2e.overwriteKeyId = null;
      if (!clearDirty(seq)) App.again = true;
    }
    if (inbox.names.length) await peopleFetch('POST', '/people/inbox/ack', { names: inbox.names });
    if (inbox.more || moreToSend) App.again = true;
    return syncSucceeded();
  })();
  return App.syncing.catch(e => { console.error('[Reverie] sync:', e); return syncFailed(0); }).finally(() => {
    App.syncing = null;
    if (App.again) { App.again = false; scheduleSync(); }
    else if (App.syncState === 'ok') setTimeout(handlePendingInvite, 0);
  });
}

// Redraw after a sync without disturbing someone mid-sentence.
function refresh() {
  render();
  if ($('modal-settings').classList.contains('open')) { renderPeople(); if (!$('panel-alerts').hidden) paintAlerts(); }
  if ($('modal-entry').classList.contains('open')) {
    Entry.with = new Set([...$('entry-chips').querySelectorAll('input:checked')].map(i => i.value));
    if (!Entry.id || App.data.memories[Entry.id]) renderEntryPeople();
  }
}

// Sync pauses (nothing is uploaded) until this device has the data key.
function needPassphrase(mode, remote = null) {
  App.e2e.mode = mode;
  App.e2e.remote = remote;
  setSyncState('locked');
  if (!App.e2e.dismissed && !$('modal-passphrase').classList.contains('open')) openPassphrase(mode);
  return false;
}
function syncSucceeded() {
  App.failures = 0;
  App.lastSyncAt = Date.now();
  App.lastSyncMsg = 'ok';
  if (App.syncState !== 'session-expired') setSyncState('ok');
  return true;
}
function syncFailed(status) {
  App.failures++;
  App.lastSyncMsg = status ? `HTTP ${status}` : 'network error';
  if (App.syncState === 'session-expired' || status === 410) return false;
  setSyncState(status === 0 ? 'offline' : (App.failures >= 2 ? 'push-failed' : 'offline'));
  return false;
}
function scheduleSync() {
  if (!canSync()) return;
  clearTimeout(App.debounce);
  App.debounce = setTimeout(() => syncNow(), PUSH_DEBOUNCE_MS);
}
function startSyncPing() {
  clearInterval(App.syncTimer);
  App.syncTimer = setInterval(() => { if (!document.hidden) syncNow(); }, SYNC_INTERVAL_MS);
}
function stopSyncPing() { clearInterval(App.syncTimer); App.syncTimer = null; }

// Google sessions: offer a non-destructive re-sign-in overlay. Token
// accounts never expire, so a 401 there is a real problem — just report it.
function handleAuthFailure() {
  if (!isGoogle()) { setSyncState('push-failed'); return; }
  if (App.authPromptOpen) return;
  App.authPromptOpen = true;
  setSyncState('session-expired');
  Auth.showSessionRefresh({
    reason: 'Your Google sign-in has expired.',
    onDone: async ok => {
      App.authPromptOpen = false;
      if (!ok) return;
      await Auth.ensureWriteKey();
      setSyncState(null);
      if (await syncNow(true)) toast('Signed in — synced ✓');
    },
  });
}

// This token was upgraded to Google on another device.
function handleMigrated() {
  if (App.data.authMethod === 'google') return;
  App.data.authMethod = 'google';
  saveLocal();
  stopSyncPing();
  setSyncState('session-expired');
  Auth.showGoogleReauth();
}

function setSyncState(s) { App.syncState = s; renderBanner(); renderSyncInfo(); }

// The front screen stays quiet unless something needs attention.
function renderBanner() {
  let html = '';
  if (App.storageBlocked) {
    html = 'This browser refused to save. Copy a backup from Settings before you close the page.';
  } else if (App.syncState === 'push-failed') {
    html = 'Your memories are safe on this device but aren’t syncing. <button data-act="retry-sync">Retry</button>';
  } else if (App.syncState === 'locked' && App.e2e.dismissed) {
    html = App.e2e.mode === 'enter'
      ? 'Sync is waiting for your passphrase. <button data-act="passphrase">Enter it</button>'
      : 'Sync is waiting for a passphrase. <button data-act="passphrase">Choose one</button>';
  } else if (App.syncState === 'session-expired' && isGoogle()) {
    html = 'Sign in with Google again to sync. <button data-act="reauth">Sign in</button>';
  }
  $('banner').innerHTML = html;
  $('banner').hidden = !html;
}
function renderSyncInfo() {
  const el = $('settings-sync-info');
  if (!el || !App.data) return;
  el.textContent = App.syncState === 'busy' ? 'Syncing…'
    : App.syncState === 'locked' ? 'Waiting for your passphrase.'
    : App.syncState === 'offline' || App.syncState === 'push-failed' ? `Couldn’t reach the Worker (${App.lastSyncMsg}).`
    : App.lastSyncAt ? `Last synced ${fmt(App.lastSyncAt)}` : 'Not synced yet on this device.';
}

// ── Toast ─────────────────────────────────────────────────────────
let toastTimer, toastFn;
function toast(msg, action) {
  $('toastMsg').textContent = msg;
  toastFn = action?.fn || null;
  $('toastAct').textContent = action?.label || '';
  $('toastAct').hidden = !action;
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('toast').hidden = true; toastFn = null; }, action ? 7000 : 3500);
}

// ── Modals ────────────────────────────────────────────────────────
function openModal(id)  { $(id)?.classList.add('open'); }
function closeModal(id) { $(id)?.classList.remove('open'); }

function appConfirm({ title, message, confirmLabel = 'OK', danger = false, copyValue = '' }) {
  return new Promise(resolve => {
    $('confirm-title').textContent = title;
    $('confirm-msg').textContent = message;
    $('confirm-copy').style.display = copyValue ? '' : 'none';
    $('confirm-copy-value').textContent = copyValue;
    const ok = $('confirm-ok');
    ok.textContent = confirmLabel;
    // A fixed red with white text reads in every colourway, light or dark.
    ok.style.background = ok.style.borderColor = danger ? '#c8372b' : '';
    ok.style.color = danger ? '#ffffff' : '';
    const overlay = $('modal-confirm');
    const onKey = e => { if (e.key === 'Escape') { e.preventDefault(); done(false); } };
    const onBackdrop = e => { if (e.target === overlay) done(false); };
    const done = v => {
      closeModal('modal-confirm');
      ok.onclick = $('confirm-cancel').onclick = null;
      document.removeEventListener('keydown', onKey);
      overlay.removeEventListener('click', onBackdrop);
      resolve(v);
    };
    ok.onclick = () => done(true);
    $('confirm-cancel').onclick = () => done(false);
    document.addEventListener('keydown', onKey);
    overlay.addEventListener('click', onBackdrop);
    openModal('modal-confirm');
    // Safe default: Enter or a stray tap lands on Cancel, not on the action.
    // Focus moves immediately, so a quick Enter can't reach the button behind.
    (danger ? $('confirm-cancel') : ok).focus();
  });
}

async function copyText(text, okMsg) {
  try { await navigator.clipboard.writeText(text); toast(okMsg); return; } catch {}
  // Fallback for browsers that refuse the async clipboard API.
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0;pointer-events:none';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    if (ok) { toast(okMsg); return; }
  } catch {}
  toast('Couldn’t copy — your browser blocked clipboard access.');
}

// ── Settings ──────────────────────────────────────────────────────
const SETTINGS_TABS = ['general', 'people', 'alerts', 'look', 'backup'];
const TAB_KEY = 'reverie_settings_tab';

function setSettingsTab(name) {
  if (!SETTINGS_TABS.includes(name)) name = 'general';
  for (const t of SETTINGS_TABS) {
    const on = t === name, tab = $('tab-' + t);
    tab.setAttribute('aria-selected', on);
    tab.tabIndex = on ? 0 : -1;
    $('panel-' + t).hidden = !on;
  }
  try { localStorage.setItem(TAB_KEY, name); } catch {}
  if (name === 'people') renderPeople();
  if (name === 'alerts') renderAlerts();
  if (name === 'look') renderLook();
  document.querySelector('#modal-settings .modal-body').scrollTop = 0;
}
document.querySelector('#modal-settings .tabs').addEventListener('click', e => {
  const t = e.target.closest('[data-tab]');
  if (t) setSettingsTab(t.dataset.tab);
});
document.querySelector('#modal-settings .tabs').addEventListener('keydown', e => {
  if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
  const cur = SETTINGS_TABS.findIndex(t => $('tab-' + t).getAttribute('aria-selected') === 'true');
  const next = SETTINGS_TABS[(cur + (e.key === 'ArrowRight' ? 1 : SETTINGS_TABS.length - 1)) % SETTINGS_TABS.length];
  setSettingsTab(next);
  $('tab-' + next).focus();
  e.preventDefault();
});

function renderEncryptionSection() {
  $('settings-e2e').style.display = isGuest() ? 'none' : '';
  if (isGuest()) return;
  const dek = getDek();
  $('settings-e2e-status').textContent = dek
    ? 'Memories are encrypted on this device before they’re uploaded. Your Worker can’t read them.'
    : (App.e2e.mode === 'enter'
        ? 'Enter your passphrase to unlock sync on this device.'
        : 'Choose a passphrase to turn on sync. Nothing is uploaded until you do.');
  const btn = $('settings-e2e-btn');
  btn.textContent = dek ? 'Change passphrase' : (App.e2e.mode === 'enter' ? 'Enter passphrase' : 'Set passphrase');
  btn.dataset.mode = dek ? 'change' : (App.e2e.mode || 'set');
}

function openSettings(tab) {
  Auth.renderSettingsSection();               // hides the Worker URL for guests
  renderEncryptionSection();
  $('settings-worker-url').value = isGuest() ? '' : App.data.workerUrl || '';
  $('settings-signout-all').style.display = Auth.isGoogleAccount() ? '' : 'none';
  $('settings-account-btn').textContent = isGuest() ? 'Create or load an account' : 'Switch account';
  $('settings-account-btn').className = `btn btn-sm ${isGuest() ? 'btn-primary' : 'btn-ghost'}`;
  renderSyncInfo();
  $('app-version').textContent = `Reverie ${APP_VERSION}`;
  openModal('modal-settings');
  setSettingsTab(typeof tab === 'string' ? tab : (localStorage.getItem(TAB_KEY) || 'general'));
}

function renderPeople() {
  const guest = isGuest();
  $('people-guest').hidden = !guest;
  $('people-main').hidden = guest;
  if (guest) return;
  if (document.activeElement !== $('my-name')) $('my-name').value = myName();
  const people = People.list();
  $('people-list').innerHTML = people.map(p => {
    const n = all().filter(m => m.from === p.pid).length, s = all().filter(m => m.with?.includes(p.pid)).length;
    const sub = p.gone ? 'No longer connected' : `${n} from them, ${s} from you`;
    return `<li class="settings-row"><div><div class="settings-row-label">${esc(p.name)}</div><div class="settings-row-sub">${sub}</div></div>
      <button class="btn btn-ghost btn-sm" type="button" data-remove="${esc(p.pid)}">Remove</button></li>`;
  }).join('');
  $('people-none').hidden = !!people.length;
  $('invite-list').innerHTML = openInvites().map(v => `<li class="settings-row"><div><div class="settings-row-label">Invite not used yet</div>
      <div class="settings-row-sub">Expires ${esc(fmtDay(v.createdAt + INVITE_DAYS * 864e5))}</div></div>
      <button class="btn btn-ghost btn-sm" type="button" data-cancel="${esc(v.id)}">Cancel</button></li>`).join('');
}

async function inviteSomeone() {
  if (!myName()) { $('my-name').focus(); toast('Add your name first, so they know who it’s from.'); return; }
  const btn = $('invite-btn');
  btn.disabled = true; btn.textContent = 'Creating link…';
  const r = await createInvite();
  btn.disabled = false; btn.textContent = 'Create invite link';
  if (r.error) { toast(r.error); return; }
  renderPeople();
  $('invite-link').textContent = r.link;
  $('invite-result').hidden = false;
  $('invite-share').hidden = !navigator.share;
}

// ── Alerts ────────────────────────────────────────────────────────
// Alerts.server: null until the Worker has answered, '' if it has no ntfy.
const Alerts = { server: null, failed: false };
const alertsMsg = (text, bad) => { $('nt-msg').textContent = text; $('nt-msg').classList.toggle('bad', !!bad); };

async function renderAlerts() {
  alertsMsg('');
  Alerts.failed = false;
  paintAlerts();
  if (isGuest() || !App.data.identity) return;
  const r = await peopleFetch('GET', '/people/notify');
  // A Worker from before 1.1 answers 404.
  if (r.ok || r.status === 404) Alerts.server = r.server || '';
  else Alerts.failed = true;
  paintAlerts();
}
function paintAlerts() {
  const n = App.data.notify, ready = !isGuest() && !!App.data.identity;
  const has = ready && !!Alerts.server;
  $('alerts-note').hidden = has;
  $('alerts-note').textContent = isGuest() ? 'Notifications are for shared memories, so they need an account.'
    : !ready ? 'Finish setting up sync first.'
    : Alerts.failed ? 'Couldn’t reach your Worker. Try again when you’re online.'
    : Alerts.server === null ? 'Checking your Worker…'
    : 'This Worker isn’t set up for notifications. Whoever runs it can add its NTFY_SERVER variable.';
  $('alerts-main').hidden = !has;
  if (!has) return;
  $('nt-on').checked = !!n.on;
  $('nt-setup').hidden = !n.on;
  $('nt-names').checked = n.names !== false;
  $('nt-server').textContent = Alerts.server;
  $('nt-topic').textContent = n.topic;
  $('nt-open').hidden = !/Android/i.test(navigator.userAgent);
  $('nt-open').href = `ntfy://${Alerts.server.replace(/^https:\/\//, '')}/${n.topic}?display=Reverie`;
}
async function saveNotify(patch) {
  setNotify(patch);
  paintAlerts();
  alertsMsg('');
  // If this fails, the next sync sends it.
  if (!await registerNotify()) alertsMsg('Saved here. It’ll take effect once your Worker can be reached.', true);
}
async function testNotify() {
  const btn = $('nt-test');
  btn.disabled = true;
  alertsMsg('Sending…');
  await registerNotify(true);
  const r = await peopleFetch('POST', '/people/notify/test', { topic: App.data.notify.topic });
  btn.disabled = false;
  if (r.ok) alertsMsg('Sent. If it doesn’t show up, check that the ntfy app is subscribed and signed in.');
  else alertsMsg(`Couldn’t send it: ${r.error || 'your Worker can’t be reached'}.`, true);
}

async function switchAccount() {
  closeModal('modal-settings');
  if (isGuest()) { Auth.showAccountSetup(); return; }
  const token   = App.data.userToken;
  const isTok   = Auth.isTokenAccount() && token;
  const unsynced = isDirty() ? '\n\nThis device has changes that haven’t synced yet. They’ll be lost.' : '';
  const go = await appConfirm({
    title: 'Switch account?',
    message: (isTok
      ? 'Switching clears this device. Save this account’s token first. You’ll need it and your passphrase to get back in.'
      : 'Switching clears this device. Your memories come back when you sign in again with your passphrase.') + unsynced,
    copyValue: isTok ? token : '',
    confirmLabel: 'Switch account',
    danger: true,
  });
  if (!go) { openSettings(); return; }
  Object.keys(localStorage).filter(k => k.startsWith('reverie_')).forEach(k => localStorage.removeItem(k));
  history.replaceState({ depth: 0 }, '', location.pathname);
  location.reload();
}

// ── Look ──────────────────────────────────────────────────────────
function applyLook(key, attr, value, normal) {
  const r = document.documentElement;
  if (value === normal) { delete r.dataset[attr]; ls.remove(key); }
  else { r.dataset[attr] = value; try { localStorage.setItem(key, value); } catch {} }
  renderLook();
  render();
}
function renderLook() {
  const d = document.documentElement.dataset;
  for (const b of $('mode-seg').children)  b.setAttribute('aria-pressed', b.dataset.mode === (d.mode || 'auto'));
  for (const b of $('color-seg').children) b.setAttribute('aria-pressed', b.dataset.colors === (d.colors || 'mixed'));
}

// ── Backup ────────────────────────────────────────────────────────
function backupJson() {
  const memories = all().map(({ sent, ...m }) => ({ ...m, ...(m.with ? { sharedWith: m.with.map(People.name) } : {}) }));
  return JSON.stringify({ app: 'Reverie', version: APP_VERSION, exportedAt: new Date().toISOString(), memories }, null, 2);
}
async function restoreBackup(file) {
  let list;
  try {
    const j = JSON.parse(await file.text());
    if (j.app !== 'Reverie' || !Array.isArray(j.memories)) throw 0;
    list = j.memories;
  } catch { toast('That isn’t a Reverie backup file.'); return; }
  let n = 0;
  for (const m of list) {
    const text = cleanText(m?.text);
    if (!text || typeof m.id !== 'string' || !/^(p1[\w-]{43}\.)?[a-z0-9]{8,40}$/.test(m.id) || App.data.memories[m.id]) continue;
    const t = Date.now(), made = Number(m.createdAt) || t;
    App.data.memories[m.id] = {
      id: m.id, text, rev: Number(m.rev) || made, createdAt: made, updatedAt: t,
      ...(m.id.includes('.') ? { from: m.id.split('.')[0], fromName: cleanName(m.fromName) || 'Someone' } : {}),
    };
    delete App.data.tombstones[m.id];
    n++;
  }
  if (n) changed();
  toast(n ? `Restored ${n} ${n === 1 ? 'memory' : 'memories'}` : 'Everything in that backup is already here.');
}

// ── Auth callbacks ────────────────────────────────────────────────
function onSignedIn(data, isNew) {
  const incoming = mergeData(data);
  // Keep anything made on this device before signing in (e.g. as a guest).
  App.data = { ...incoming, ...mergeCollections(incoming, App.data || {}) };
  App.data.lastModified = Date.now();
  App.pendingWorker = '';
  App.e2e.dismissed = false;
  markDirty();
  saveLocal();
  render();
  setSyncState(null);
  // Deferred: auth.js stores the fresh Google ID token right after this
  // callback returns, and the write key can only be minted once it has.
  setTimeout(async () => {
    await Auth.ensureWriteKey();
    refreshGoogleClientId();
    startSyncPing();
    syncNow(true);
  }, 0);
}
function onGuestReady() {
  App.pendingWorker = '';
  ls.remove(PENDING_KEY);
  saveLocal();
  route();
}

async function fetchGoogleClientId() {
  const base = getWorkerUrl();
  if (!base) return '';
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 5000);
  try {
    const res = await fetch(`${base}/auth/config`, { signal: ctl.signal });
    if (!res.ok) return '';
    return (await res.json()).googleClientId || '';
  } catch { return ''; }
  finally { clearTimeout(t); }
}

// ── Boot ──────────────────────────────────────────────────────────
let authConfig = null;
const refreshGoogleClientId = () => fetchGoogleClientId().then(id => { if (id) authConfig.googleClientId = id; });
async function boot() {
  const stored = ls.get(STORAGE_KEY);
  App.data = stored ? mergeData(stored) : defaultData();

  if (location.hash.startsWith('#invite=')) {
    const inv = readInvite(location.hash.slice(8));
    history.replaceState({ depth: 0 }, '', location.pathname + location.search);
    if (inv) ls.set(PENDING_KEY, inv);
    else setTimeout(() => toast('That invite link is damaged. Ask for a new one.'), 0);
  }
  if (!history.state) history.replaceState({ depth: 0 }, '');

  authConfig = {
    googleClientId:    '',
    hmacSalt:          HMAC_SALT,
    storageKey:        STORAGE_KEY,
    storageAuthKey:    STORAGE_AUTH_KEY,
    storageDismissKey: STORAGE_DISMISS_KEY,
    storageWriteKey:   STORAGE_WRITE_KEY,
    workerBase:        getWorkerUrl,
    setWorker:         url => { App.pendingWorker = (url || '').trim().replace(/\/+$/, ''); },
    inviteFrom:        () => pendingInvite()?.name || '',
    getName:           myName,
    setName:           setMyName,
    getData:           () => App.data,
    setData:           d => { App.data = d; saveLocal(); },
    mergeData,
    onSignedIn,
    onGuestReady,
    onSessionExpired:  () => {},
    pushToWorker,
    startSyncPing,
    openModal,
    closeModal,
    toast,
    appName:           'Reverie',
    appEmoji:          '',
  };
  Auth.init(authConfig);
  route();

  const inv = pendingInvite();
  if (!stored || (isGuest() && (inv || !App.data.authMethod))) {
    if (inv) App.pendingWorker = inv.worker;
    Auth.showAccountSetup();
    return;
  }
  if (isGuest()) return;

  refreshGoogleClientId();
  // With a write key this device can keep syncing after Google's one-hour
  // sign-in lapses, so opening the app never starts with a sign-in screen.
  if (isGoogle() && !Auth.getWriteKey()) {
    if (!await Auth.verifyGoogleSession()) { setSyncState('session-expired'); return; }
    await Auth.ensureWriteKey();
  }
  startSyncPing();
  syncNow(isDirty());
}

// ── Wiring ────────────────────────────────────────────────────────
$('btnAdd').addEventListener('click', () => openView('add'));
$('list-add').addEventListener('click', () => openView('add'));
$('btnRemember').addEventListener('click', () => openView('remember'));
$('back').addEventListener('click', goBack);
$('list-back').addEventListener('click', goBack);
$('btnSettings').addEventListener('click', openSettings);
$('stage').addEventListener('click', () => { if (View.name === 'front' && !String(getSelection())) nextMemory(); });
$('stage').addEventListener('keydown', e => {
  if (View.name === 'front' && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); nextMemory(); }
});
$('bands').addEventListener('click', e => { const b = e.target.closest('[data-id]'); if (b) openView('m', b.dataset.id); });
$('filters').addEventListener('click', e => { const b = e.target.closest('[data-filter]'); if (b) { View.filter = b.dataset.filter; renderList(); } });

$('act-edit').addEventListener('click', () => openView('edit', View.id));
$('act-delete').addEventListener('click', () => {
  const id = View.id;
  letFade(id);
  toast(`It’ll fade over the next ${FADE_DAYS} days`, { label: 'Undo', fn: () => holdOn(id) });
  goBack();
});
$('act-hold').addEventListener('click', () => { holdOn(View.id); toast('Back in full color'); });
$('act-forget').addEventListener('click', async () => {
  const id = View.id;
  const go = await appConfirm({ title: 'Forget this now?', message: 'It’ll be gone from all your devices right away, and this can’t be undone. Anyone you shared it with keeps their copy.', confirmLabel: 'Forget it', danger: true });
  if (!go) return;
  forgetNow(id);
  goBack();
});

$('entry-text').addEventListener('input', () => { updateCount(); if (!Entry.id) ls.set(DRAFT_KEY, $('entry-text').value); });
$('entry-text').addEventListener('keydown', e => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); saveEntry(); } });
$('entry-form').addEventListener('submit', e => { e.preventDefault(); saveEntry(); });
$('entry-close').addEventListener('click', goBack);
$('modal-entry').addEventListener('click', e => {
  if (e.target.id === 'modal-entry') goBack();
  if (e.target.id === 'entry-invite') { goBack(); openSettings('people'); }
});

$('toastAct').addEventListener('click', () => { const f = toastFn; toastFn = null; $('toast').hidden = true; f?.(); });
$('banner').addEventListener('click', e => {
  const act = e.target.closest('[data-act]')?.dataset.act;
  if (act === 'retry-sync') syncNow(true);
  if (act === 'reauth') { App.authPromptOpen = false; handleAuthFailure(); }
  if (act === 'passphrase') { App.e2e.dismissed = false; openPassphrase(App.e2e.mode || 'set'); }
});
document.querySelectorAll('[data-close]').forEach(b => b.addEventListener('click', () => closeModal(b.dataset.close)));
$('modal-settings').addEventListener('click', e => { if (e.target.id === 'modal-settings') closeModal('modal-settings'); });
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || $('modal-confirm').classList.contains('open')) return;
  if ($('modal-entry').classList.contains('open')) goBack();
  else if ($('modal-settings').classList.contains('open')) closeModal('modal-settings');
  else if (!document.querySelector('.modal-overlay.open') && View.name !== 'front') goBack();
});

$('settings-token-copy').addEventListener('click', () => copyText(App.data.userToken || '', 'Token copied'));
$('confirm-copy-btn').addEventListener('click', () => copyText($('confirm-copy-value').textContent, 'Token copied'));
$('settings-worker-save').addEventListener('click', async () => {
  if (isGuest()) return;
  const v = $('settings-worker-url').value.trim().replace(/\/+$/, '');
  if (v === App.data.workerUrl) { toast('That’s already your Worker URL'); return; }
  let ok = false;
  try { ok = (await (await fetch(v + '/')).json()).app === 'Reverie'; } catch {}
  if (!ok) { toast('That doesn’t look like a Reverie Worker. Check the URL.'); return; }
  App.data.workerUrl = v;
  ls.remove(REG_KEY);
  saveLocal();
  authConfig.googleClientId = await fetchGoogleClientId();
  toast('Worker URL saved on this browser');
  syncNow(true);
});
$('settings-sync-now').addEventListener('click', async () => {
  const ok = await syncNow(true);
  if (App.syncState === 'locked') { closeModal('modal-settings'); App.e2e.dismissed = false; openPassphrase(App.e2e.mode || 'set'); return; }
  toast(ok ? 'Synced' : 'Couldn’t sync. Your memories are safe on this device.');
});
$('settings-upgrade-btn').addEventListener('click', () => {
  if (!window.google?.accounts?.id || !Auth.isGoogleAuthAvailable()) {
    toast('Google sign-in isn’t available. Check the Worker’s GOOGLE_CLIENT_ID, then reload.');
    return;
  }
  closeModal('modal-settings');
  Auth.showGoogleUpgradeFlow();
});
$('settings-account-btn').addEventListener('click', switchAccount);
$('settings-signout-all').addEventListener('click', async () => {
  const go = await appConfirm({
    title: 'Sign out on all devices?',
    message: 'Every device, this one included, will need to sign in with Google again before it can sync.',
    confirmLabel: 'Sign out everywhere', danger: true,
  });
  if (!go) return;
  const ok = await Auth.revokeWriteKeys();
  toast(ok ? 'Signed out on all devices' : 'Couldn’t sign out everywhere. Sync once, then try again.');
  if (ok) { closeModal('modal-settings'); handleAuthFailure(); }
});
$('settings-e2e-btn').addEventListener('click', e => {
  closeModal('modal-settings');
  App.e2e.dismissed = false;
  openPassphrase(e.currentTarget.dataset.mode || 'set');
});

$('my-name').addEventListener('change', e => { setMyName(e.target.value); changed(); toast('Name saved'); });
$('invite-btn').addEventListener('click', inviteSomeone);
$('invite-copy').addEventListener('click', () => copyText($('invite-link').textContent, 'Invite link copied'));
$('invite-share').addEventListener('click', () => {
  navigator.share({ title: 'Reverie', text: 'I’d like to share memories with you.', url: $('invite-link').textContent }).catch(() => {});
});
$('people-list').addEventListener('click', async e => {
  const pid = e.target.closest('[data-remove]')?.dataset.remove;
  if (!pid) return;
  const name = People.name(pid);
  const go = await appConfirm({ title: `Remove ${name}?`, message: 'You won’t be able to share with each other unless one of you sends a new invite. You both keep every memory you already have.', confirmLabel: 'Remove', danger: true });
  if (go) { await removePerson(pid); renderPeople(); }
});

$('invite-list').addEventListener('click', async e => {
  const id = e.target.closest('[data-cancel]')?.dataset.cancel;
  if (id) { toast(await cancelInvite(id) ? 'Invite cancelled' : 'Couldn’t reach the Worker. Try again.'); renderPeople(); }
});

$('nt-on').addEventListener('change', e => saveNotify({ on: e.target.checked }));
$('nt-names').addEventListener('change', e => saveNotify({ names: e.target.checked }));
$('nt-test').addEventListener('click', testNotify);
$('nt-copy').addEventListener('click', () => copyText(App.data.notify.topic, 'Topic copied'));

$('mode-seg').addEventListener('click', e => { const v = e.target.closest('[data-mode]')?.dataset.mode; if (v) applyLook(MODE_KEY, 'mode', v, 'auto'); });
$('color-seg').addEventListener('click', e => { const v = e.target.closest('[data-colors]')?.dataset.colors; if (v) applyLook(LOOK_KEY, 'colors', v, 'mixed'); });

$('settings-export').addEventListener('click', () => copyText(backupJson(), 'Backup copied'));
$('settings-download').addEventListener('click', () => {
  const url = URL.createObjectURL(new Blob([backupJson()], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `reverie-backup-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
$('settings-restore').addEventListener('click', () => $('restore-file').click());
$('restore-file').addEventListener('change', async e => { if (e.target.files[0]) await restoreBackup(e.target.files[0]); e.target.value = ''; });

// ── Passphrase dialog ─────────────────────────────────────────────
// Modes: set (first time), enter (a new device), change (rewrap the same data
// key), replace (forgot it: overwrite the synced copy with this device's data
// under a new passphrase).
const PP_TEXT = {
  set: {
    title: 'Choose a passphrase',
    intro: 'It locks your memories before they leave this device, so nobody else can read them, not even whoever runs the Worker. You’ll enter it once on each device.',
    ok: 'Lock and sync',
  },
  enter: {
    title: 'Enter your passphrase',
    intro: 'Your synced memories are locked. Enter the passphrase you chose on your other device.',
    ok: 'Unlock',
  },
  change: {
    title: 'Change passphrase',
    intro: 'Your other devices keep working. Anyone signing in on a new device will need the new one.',
    ok: 'Change passphrase',
  },
  replace: {
    title: 'Start over with a new passphrase',
    intro: 'The synced copy will be replaced with what’s on this device. Your other devices will ask for the new passphrase.',
    ok: 'Replace synced data',
  },
};

function openPassphrase(mode) {
  const t = PP_TEXT[mode] || PP_TEXT.set;
  const confirming = mode !== 'enter';
  $('modal-passphrase').dataset.mode = mode;
  $('pp-title').textContent = t.title;
  $('pp-intro').textContent = t.intro;
  $('pp-ok').textContent = t.ok;
  $('pp-ok').disabled = false;
  $('pp-1').value = $('pp-2').value = '';
  $('pp-1').autocomplete = confirming ? 'new-password' : 'current-password';
  $('pp-1-label').textContent = mode === 'change' || mode === 'replace' ? 'New passphrase' : 'Passphrase';
  $('pp-2-group').style.display = confirming ? '' : 'none';
  $('pp-warn').style.display = confirming ? '' : 'none';
  $('pp-forgot').style.display = mode === 'enter' ? '' : 'none';
  $('pp-err').textContent = '';
  openModal('modal-passphrase');
  setTimeout(() => $('pp-1').focus(), 50);
}

async function submitPassphrase() {
  const mode = $('modal-passphrase').dataset.mode;
  const p1 = $('pp-1').value, p2 = $('pp-2').value;
  const err = msg => { $('pp-err').textContent = msg; $('pp-ok').disabled = false; $('pp-ok').textContent = (PP_TEXT[mode] || PP_TEXT.set).ok; };
  if (mode !== 'enter') {
    if (p1.length < MIN_PASSPHRASE) return err(`Use at least ${MIN_PASSPHRASE} characters. A few unrelated words work well.`);
    if (p1 !== p2) return err('The two passphrases don’t match.');
  } else if (!p1) return err('Enter your passphrase.');
  $('pp-ok').disabled = true;
  $('pp-ok').textContent = 'Working…';

  try {
    if (mode === 'enter') {
      const remote = App.e2e.remote;
      if (!remote) { closeModal('modal-passphrase'); syncNow(true); return; }
      let raw;
      try { raw = await unwrapDataKey(remote, p1); }
      catch { return err('That passphrase doesn’t match this account.'); }
      ls.set(DEK_KEY, { keyId: remote.keyId, key: toB64(raw), kdf: remote.kdf, wrap: remote.wrap, wrapAt: remote.wrapAt || 0 });
      closeModal('modal-passphrase');
      setSyncState(null);
      toast('Unlocked — syncing…');
      if (await syncNow(true)) toast('Unlocked and synced ✓');
      return;
    }
    if (mode === 'change') {
      const dek = getDek();
      if (!dek) return err('This device doesn’t have the encryption key yet.');
      ls.set(DEK_KEY, { ...dek, ...await wrapDataKey(fromB64(dek.key), p1) });
      markDirty();
      closeModal('modal-passphrase');
      toast((await syncNow(true)) ? 'Passphrase changed ✓' : 'Passphrase changed — it’ll sync when the Worker is reachable.');
      return;
    }
    // set / replace: a fresh data key
    const raw = randBytes(32);
    if (mode === 'replace') App.e2e.overwriteKeyId = App.e2e.remote?.keyId || null;
    ls.set(DEK_KEY, { keyId: newId(), key: toB64(raw), ...await wrapDataKey(raw, p1) });
    markDirty();
    closeModal('modal-passphrase');
    setSyncState(null);
    toast('Encrypting and syncing…');
    if (await syncNow(true)) toast('Encrypted and synced ✓');
  } catch (e) {
    console.error('[Reverie] passphrase:', e);
    err('Something went wrong — try again.');
  }
}

$('pp-form').addEventListener('submit', e => { e.preventDefault(); submitPassphrase(); });
$('pp-later').addEventListener('click', () => {
  closeModal('modal-passphrase');
  if (!getDek()) { App.e2e.dismissed = true; renderBanner(); }
});
$('pp-show').addEventListener('change', e => {
  $('pp-1').type = $('pp-2').type = e.target.checked ? 'text' : 'password';
});
$('pp-forgot').addEventListener('click', async () => {
  closeModal('modal-passphrase');
  const go = await appConfirm({
    title: 'Forgot your passphrase?',
    message: 'It can’t be recovered — not even from your Worker. You can replace the synced copy with what’s on this device, protected by a new passphrase.\n\nAnything that exists only on your other devices will be lost, and they’ll ask for the new passphrase.',
    confirmLabel: 'Replace synced data', danger: true,
  });
  openPassphrase(go ? 'replace' : 'enter');
});

// ── Housekeeping ──────────────────────────────────────────────────
let hiddenAt = 0;
document.addEventListener('visibilitychange', () => {
  if (!App.data) return;
  if (document.hidden) {
    hiddenAt = Date.now();
    if (isDirty()) syncNow(true);
    return;
  }
  const away = hiddenAt ? Date.now() - hiddenAt : 0;
  hiddenAt = 0;
  if (away >= FOREGROUND_PULL_MS) syncNow();
  // Coming back after a while is like opening it again: a different memory.
  if (away >= 30 * 60_000 && View.name === 'front' && !document.querySelector('.modal-overlay.open')) nextMemory();
});

// Another tab changed something: take it in, rather than overwriting it later.
window.addEventListener('storage', e => {
  if (e.key !== STORAGE_KEY || !App.data) return;
  const other = ls.get(STORAGE_KEY);
  if (!other || other.userToken !== App.data.userToken || other.authMethod !== App.data.authMethod) { location.reload(); return; }
  App.data = mergeProfiles(App.data, other);
  refresh();
});

new ResizeObserver(() => { if (App.data && View.name !== 'remember') fitText(); }).observe($('stage'));
document.fonts?.ready.then(() => { if (App.data && View.name !== 'remember') fitText(); });
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});

boot();
