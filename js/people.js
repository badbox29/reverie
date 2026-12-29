/* Reverie — people and sharing
 *
 * Every account carries a "person": two P-256 key pairs kept inside the
 * encrypted document, so they follow the account across devices and through a
 * token → Google upgrade.
 *   sign — signs requests to /people/*; its hash is the person id (p1…)
 *   box  — agrees a secret with someone else's box key, to seal memories
 *
 * An invite is a link holding a random key. The Worker stores the invite
 * sealed with that key, and the key sits after the # in the link, which
 * browsers never send anywhere. Accepting swaps public keys both ways. After
 * that, each memory is sealed so only the two people can open it.
 *
 * The receiver keeps their own copy. The sender's later edits update it;
 * the sender deleting theirs does not.
 */
'use strict';

const INVITE_DAYS   = 7;
const PENDING_KEY   = 'reverie_pending_invite';

const b64u    = buf => toB64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u  = s => fromB64(s.replace(/-/g, '+').replace(/_/g, '/'));

const People = {
  // Everyone we can currently share with, by name.
  list: () => Object.values(App.data.people)
    .filter(p => !p.removed).sort((a, b) => a.name.localeCompare(b.name)),
  sharable: () => People.list().filter(p => !p.gone),
  name: pid => App.data.people[pid]?.name || 'Someone',
};

// ── Keys ──────────────────────────────────────────────────────────
async function newIdentity() {
  const s = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const b = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const out = async k => ({
    pub:  toB64(await crypto.subtle.exportKey('raw', k.publicKey)),
    priv: toB64(await crypto.subtle.exportKey('pkcs8', k.privateKey)),
  });
  const sign = await out(s);
  return {
    pid: 'p1' + b64u(await crypto.subtle.digest('SHA-256', fromB64(sign.pub))),
    sign, box: await out(b), createdAt: Date.now(),
  };
}

// The secret two people share: same result from either side.
const pairKeys = new Map();
async function pairKey(pid, boxPub) {
  const me = App.data.identity;
  const id = `${me.pid}|${pid}|${boxPub}`;
  if (!pairKeys.has(id)) {
    const priv = await crypto.subtle.importKey('pkcs8', fromB64(me.box.priv), { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const pub  = await crypto.subtle.importKey('raw', fromB64(boxPub), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256);
    const km   = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    pairKeys.set(id, await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: te.encode('reverie-pair-v1|' + [me.pid, pid].sort().join('|')) },
      km, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']));
  }
  return pairKeys.get(id);
}

async function lock(key, obj, label) {
  const iv = randBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(label) }, key, te.encode(JSON.stringify(obj)));
  return { iv: toB64(iv), ct: toB64(ct) };
}
async function unlock(key, sealed, label) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(sealed.iv), additionalData: te.encode(label) }, key, fromB64(sealed.ct));
  return JSON.parse(td.decode(pt));
}
const linkKey  = k => crypto.subtle.importKey('raw', unb64u(k), 'AES-GCM', false, ['encrypt', 'decrypt']);
const memLabel = (from, to, id, rev) => `reverie-memory-v1|${from}|${to}|${id}|${rev}`;

// ── Requests ──────────────────────────────────────────────────────
// Must match verifyPerson() in worker.js.
async function peopleFetch(method, path, obj) {
  const me = App.data.identity;
  if (!me || !getWorkerUrl()) return { ok: false, status: 0 };
  const body = obj === undefined ? '' : JSON.stringify(obj);
  const ts   = String(Date.now());
  const hash = b64u(await crypto.subtle.digest('SHA-256', te.encode(body)));
  const key  = await crypto.subtle.importKey('pkcs8', fromB64(me.sign.priv), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig  = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, te.encode(`${method}:${path}:${ts}:${hash}`));
  try {
    const res = await fetch(getWorkerUrl() + path, {
      method,
      headers: { 'X-Person-Key': b64u(fromB64(me.sign.pub)), 'X-Timestamp': ts, 'X-Signature': b64u(sig), ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body || undefined,
    });
    const data = await res.json().catch(() => ({}));
    return { ...data, ok: res.ok, status: res.status };
  } catch { return { ok: false, status: 0 }; }
}

const myCard = () => ({ pid: App.data.identity.pid, box: App.data.identity.box.pub, name: myName() || 'Someone' });

function addPerson(card) {
  if (!card?.pid || !card.box) return;
  const now = Date.now();
  App.data.people[card.pid] = { pid: card.pid, box: card.box, name: cleanName(card.name) || 'Someone', addedAt: now, updatedAt: now };
}

// ── Invites ───────────────────────────────────────────────────────
async function createInvite() {
  if (!await syncNow(true)) return { error: 'Couldn’t reach your Worker — try again when you’re synced.' };
  const id = b64u(randBytes(16)), key = b64u(randBytes(32));
  const sealed = await lock(await linkKey(key), myCard(), `reverie-invite-v1|${id}`);
  const r = await peopleFetch('POST', '/people/invite', { id, sealed });
  if (!r.ok) return { error: r.error || 'Couldn’t create the invite — try again.' };
  App.data.invites[id] = { id, key, createdAt: Date.now() };
  changed();
  const payload = b64u(te.encode(JSON.stringify({ i: id, k: key, w: getWorkerUrl(), n: myName() })));
  return { link: `${location.origin}${location.pathname}#invite=${payload}` };
}

function readInvite(hash) {
  try {
    const p = JSON.parse(td.decode(unb64u(hash)));
    const u = new URL(p.w);
    if (u.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(u.hostname)) return null;
    if (!/^[A-Za-z0-9_-]{22}$/.test(p.i) || !/^[A-Za-z0-9_-]{43}$/.test(p.k)) return null;
    return { id: p.i, key: p.k, worker: p.w.replace(/\/+$/, ''), name: cleanName(p.n) || 'Someone' };
  } catch { return null; }
}
const pendingInvite = () => ls.get(PENDING_KEY);

// Runs after a sync succeeds, so the account and its keys are safely stored.
let acceptingInvite = false;
async function handlePendingInvite() {
  const inv = pendingInvite();
  if (!inv || acceptingInvite || isGuest() || !App.data.identity || document.querySelector('.modal-overlay.open')) return;
  acceptingInvite = true;
  try {
    if (inv.worker !== getWorkerUrl()) {
      ls.remove(PENDING_KEY);
      await appConfirm({ title: 'Different Worker', message: `${inv.name}’s invite is for ${inv.worker}, and this account uses ${getWorkerUrl()}. People can only share when they’re on the same Worker.`, confirmLabel: 'OK' });
      return;
    }
    const go = await appConfirm({
      title: `Connect with ${inv.name}?`,
      message: `You’ll be able to share memories with each other. Nothing you already have is shared until you choose to.`,
      confirmLabel: 'Connect',
    });
    if (!go) { ls.remove(PENDING_KEY); return; }
    const path = `/people/invite/${inv.id}`;
    const got  = await peopleFetch('GET', path);
    if (!got.ok) {
      if (got.status) ls.remove(PENDING_KEY);
      toast(got.error || 'Couldn’t reach the Worker — open the invite link again.');
      return;
    }
    let card, key;
    try {
      key  = await linkKey(inv.key);
      card = await unlock(key, got.sealed, `reverie-invite-v1|${inv.id}`);
      if (card.pid !== got.from) throw new Error('mismatch');
    } catch { ls.remove(PENDING_KEY); toast('That invite link is damaged — ask for a new one.'); return; }
    if (card.pid === App.data.identity.pid) { ls.remove(PENDING_KEY); toast('That’s your own invite — send it to someone else.'); return; }
    const r = await peopleFetch('POST', `${path}/accept`, { sealed: await lock(key, myCard(), `reverie-accept-v1|${inv.id}`) });
    if (!r.ok) { if (r.status) ls.remove(PENDING_KEY); toast(r.error || 'Couldn’t connect — open the link again.'); return; }
    ls.remove(PENDING_KEY);
    addPerson(card);
    changed();
    toast(`You and ${cleanName(card.name)} are connected`);
  } finally { acceptingInvite = false; }
}

const openInvites = () => Object.values(App.data.invites)
  .filter(v => !v.done && v.createdAt > Date.now() - INVITE_DAYS * 864e5).sort((a, b) => b.createdAt - a.createdAt);
async function cancelInvite(id) {
  const r = await peopleFetch('DELETE', `/people/invite/${id}`);
  if (!r.ok && r.status !== 404) return false;
  App.data.invites[id] = { ...App.data.invites[id], done: true };
  $('invite-result').hidden = true;
  changed();
  return true;
}

async function removePerson(pid) {
  const p = App.data.people[pid];
  if (!p) return;
  const now = Date.now();
  App.data.people[pid] = { ...p, removed: now, unlink: true, updatedAt: now };
  changed();
}

// ── Collecting and delivering ─────────────────────────────────────
// Called inside syncNow(). Returns the inbox items that are now part of
// App.data; they're cleared from the Worker only after the push succeeds.
async function collectInbox() {
  const box = await peopleFetch('GET', '/people/inbox');
  if (!box.ok) return { names: [], more: false };
  const names = [], fresh = [];
  for (const it of box.items || []) {
    try {
      if (it.kind === 'hello') {
        const inv = App.data.invites[it.id];
        // Made on another device and not synced here yet: leave it for later.
        // The Worker drops it by itself after two weeks.
        if (!inv) continue;
        const card = await unlock(await linkKey(inv.key), it.sealed, `reverie-accept-v1|${it.id}`);
        if (card.pid !== it.from) throw new Error('mismatch');
        if (!inv.done) {
          addPerson(card);
          App.data.invites[it.id] = { ...inv, done: true };
          toast(`${cleanName(card.name)} accepted your invite`);
        }
      } else if (it.kind === 'memory') {
        const p = App.data.people[it.from];
        if (!p) continue;                     // their "hello" is still on its way
        if (!p.removed) {
          const m = await unlock(await pairKey(p.pid, p.box), it.sealed, memLabel(p.pid, App.data.identity.pid, it.id, it.rev));
          if (receiveMemory(p, it, m)) fresh.push(p);
        }
      }
      names.push(it.name);
    } catch (e) {
      console.warn('[Reverie] unreadable delivery dropped:', e);
      names.push(it.name);
    }
  }
  if (fresh.length) {
    const who = new Set(fresh.map(p => p.pid)).size === 1 ? People.name(fresh[0].pid) : 'People';
    toast(fresh.length === 1 ? `${who} shared a memory with you` : `${who} shared ${fresh.length} memories with you`,
      { label: 'See', fn: () => openView('remember') });
  }
  return { names, more: !!box.more };
}

// True when this is a memory we didn't have before.
function receiveMemory(p, it, m) {
  const id  = `${p.pid}.${it.id}`;             // can never collide with our own
  const cur = App.data.memories[id];
  const name = cleanName(m.name);
  if (name && name !== p.name) App.data.people[p.pid] = { ...p, name, updatedAt: Date.now() };
  if (App.data.tombstones[id]) return false;   // we let it go; it stays gone
  const text = cleanText(m.text);
  if (!text || (cur && cur.rev >= it.rev)) return false;
  App.data.memories[id] = cur
    ? { ...cur, text, rev: it.rev }
    : { id, from: p.pid, fromName: name || p.name, text, rev: it.rev, createdAt: Number(m.createdAt) || it.rev, updatedAt: Date.now() };
  return !cur;
}

const undelivered = () => {
  const out = [];
  for (const m of Object.values(App.data.memories)) {
    if (m.from || m.fadeAt) continue;
    for (const pid of m.with || []) {
      const p = App.data.people[pid];
      if (p && !p.removed && !p.gone && (m.sent?.[pid] || 0) < m.rev) out.push([m, p]);
    }
  }
  return out;
};

// At most 40 per sync, to stay well inside the Worker's rate limit.
async function deliverMemories() {
  const me = App.data.identity;
  for (const p of Object.values(App.data.people).filter(p => p.unlink)) {
    const r = await peopleFetch('DELETE', `/people/link/${p.pid}`);
    if (r.ok) { const { unlink, ...rest } = App.data.people[p.pid]; App.data.people[p.pid] = { ...rest, updatedAt: Date.now() }; }
  }
  const queue = undelivered();
  // New ones per person, for a single notification however many go out at once.
  const fresh = {};
  for (const [m, p] of queue) if (!m.sent?.[p.pid]) fresh[p.pid] = (fresh[p.pid] || 0) + 1;
  let sent = 0;
  for (const [m, p] of queue.slice(0, 40)) {
    const rev = m.rev;
    const sealed = await lock(await pairKey(p.pid, p.box), { text: m.text, createdAt: m.createdAt, name: myName() }, memLabel(me.pid, p.pid, m.id, rev));
    const isNew = !m.sent?.[p.pid];
    const r = await peopleFetch('POST', `/people/share/${p.pid}`, { id: m.id, rev, sealed, ...(isNew && fresh[p.pid] ? { fresh: fresh[p.pid] } : {}) });
    if (r.ok) {
      sent++;
      if (isNew) fresh[p.pid] = 0;
      const cur = App.data.memories[m.id];
      if (cur) cur.sent = { ...cur.sent, [p.pid]: Math.max(cur.sent?.[p.pid] || 0, rev) };
    } else if (r.status === 403) {
      // A brand-new connection can take a minute to appear everywhere.
      if (Date.now() - p.addedAt > 10 * 60_000) App.data.people[p.pid] = { ...App.data.people[p.pid], gone: true, updatedAt: Date.now() };
    } else if (r.status === 0 || r.status === 429) break;
  }
  return sent > 0 && queue.length > 40;       // true: more to send right away
}

// ── Notifications (optional, through the Worker's ntfy server) ────
// The setting lives in the encrypted document, so it follows the account.
// The Worker gets a copy of just what it needs to send: the topic, and names
// if they're to be shown. Each device re-sends that copy only when it changes.
const NOTIFY_KEY = 'reverie_notify_sent';

const newTopic = () => 'reverie-' + [...randBytes(24)].map(b => 'abcdefghijkmnpqrstuvwxyz23456789'[b % 32]).join('');

function setNotify(patch) {
  const n = App.data.notify;
  App.data.notify = { ...n, topic: n.topic || newTopic(), ...patch, updatedAt: Math.max(Date.now(), (n.updatedAt || 0) + 1) };
  changed();
}

async function registerNotify(force = false) {
  const n = App.data.notify, me = App.data.identity;
  if (!me || !n?.updatedAt) return true;          // never turned on
  const want = n.on
    ? { on: true, topic: n.topic, url: `${location.origin}${location.pathname}#remember`,
        names: n.names ? Object.fromEntries(People.list().map(p => [p.pid, p.name])) : {} }
    : { on: false };
  const sig = stable([me.pid, getWorkerUrl(), want]);
  if (!force && ls.get(NOTIFY_KEY) === sig) return true;
  const r = await peopleFetch('POST', '/people/notify', want);
  if (r.ok) ls.set(NOTIFY_KEY, sig);
  return r.ok;
}
