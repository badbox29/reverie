/**
 * Reverie — Cloudflare Worker
 *
 * Sync, auth and sharing backend for Reverie. The auth and storage code comes
 * from Rounds (token accounts sign with a derived key, Google accounts sign
 * with a Worker-minted write key). Sharing between people is new here.
 *
 * Environment variables (Cloudflare dashboard → Settings → Variables and Secrets):
 *   ALLOWED_ORIGINS    — Comma-separated allowed origins, e.g. https://badbox29.github.io
 *   GOOGLE_CLIENT_ID   — Google OAuth Client ID (only needed for Google sign-in)
 *
 * KV Namespace binding:
 *   REVERIE_KV         — KV namespace for user data
 *
 * Account routes (signed as the account):
 *   GET    /, /ping              — Health check (open CORS)
 *   GET    /auth/config          — Google Client ID for the sign-in button
 *   POST   /auth/google          — Verify a Google ID token
 *   POST   /auth/verify          — Re-verify a stored Google credential
 *   POST   /auth/writekey        — Mint/return the account's request-signing key (Google)
 *   POST   /auth/revokekeys      — Drop the write key (signs out every device)
 *   POST   /auth/register        — Register a token account's signing key
 *   POST   /auth/migrate         — One-way token → Google upgrade
 *   GET/PUT /storage/:id/profile — The account's encrypted document
 *
 * People routes (signed as the person — see "People" below):
 *   POST   /people/invite            — Store a sealed one-time invite
 *   GET    /people/invite/:id        — Read a sealed invite
 *   DELETE /people/invite/:id        — Cancel an invite
 *   POST   /people/invite/:id/accept — Accept: connects both people
 *   POST   /people/share/:person     — Deliver a sealed memory to someone's inbox
 *   GET    /people/inbox             — Read what others have sent me
 *   POST   /people/inbox/ack         — Clear items this account has saved
 *   DELETE /people/link/:person      — Disconnect from someone
 */

const KV_BINDING          = 'REVERIE_KV';
const KV_TTL              = 60 * 60 * 24 * 1825; // 5 years, resets on every write
const HMAC_SALT           = 'reverie-hmac-v1';   // must match js/app.js; never change after deployment
const MAX_BODY_SIZE       = 5 * 1024 * 1024;     // the whole encrypted document
const MAX_SHARE_SIZE      = 16 * 1024;           // one invite or shared memory
const AUTH_RATE_LIMIT     = 30;   // sign-in, write key, migrate, revoke — per IP per window
const VERIFY_RATE_LIMIT   = 120;  // /auth/verify — per IP per window
const AUTH_RATE_LIMIT_WIN = 3600; // seconds
const RATE_LIMIT          = 120;  // storage / people requests per id per window
const RATE_LIMIT_WINDOW   = 60;   // seconds
const MIGRATED_TTL        = 60 * 60 * 24 * 90;
const INVITE_TTL          = 60 * 60 * 24 * 7;
const INBOX_PAGE          = 40;

// ── Response helpers ───────────────────────────────────────────────────────

function respond(body, status = 200, extra = {}) {
  return new Response(typeof body === 'string' ? body : JSON.stringify(body),
    { status, headers: { 'Content-Type': 'application/json', ...extra } });
}

// ── CORS ───────────────────────────────────────────────────────────────────

function buildCors(origin) {
  return {
    'Access-Control-Allow-Origin':   origin,
    'Access-Control-Allow-Methods':  'GET, PUT, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers':  'Content-Type, Authorization, X-Timestamp, X-Signature, X-Person-Key',
    'Access-Control-Expose-Headers': 'Retry-After, X-RateLimit-Remaining, X-Account-Migrated',
    'Vary': 'Origin',
    'Cache-Control': 'no-store',
  };
}

function getAllowedOrigin(request, allowedOrigins) {
  const origin = request.headers.get('Origin') || '';
  return allowedOrigins.includes(origin) ? origin : null;
}

// ── Account ids ────────────────────────────────────────────────────────────
//   google:{sub}  — Google accounts
//   r1{43 chars}  — token accounts: a SHA-256 fingerprint. The token itself
//                   never reaches the Worker.
const isFingerprintId = id => /^r1[A-Za-z0-9_-]{43}$/.test(id);
const isValidAccount  = id => isFingerprintId(id) || /^google:\d{10,30}$/.test(id);

// ── Rate limits ────────────────────────────────────────────────────────────
// Sign-in routes use KV so the count is shared. Everyday sync uses this
// Worker instance's memory: it's only a brake on runaway clients, and writing
// to KV on every request would eat the free plan's daily write allowance.

const recent = new Map();
function memoryLimit(key, limit, windowSec) {
  const now = Date.now(), from = now - windowSec * 1000;
  const ts  = (recent.get(key) || []).filter(t => t > from);
  if (ts.length >= limit) return { retryAfter: Math.max(1, Math.ceil((ts[0] - from) / 1000)) };
  ts.push(now);
  recent.set(key, ts);
  if (recent.size > 5000) for (const [k, v] of recent) if (v[v.length - 1] <= from) recent.delete(k);
  return null;
}

// Returns null when allowed, or { retryAfter } in seconds.

async function slidingLimit(env, key, limit, windowSec) {
  const kv  = env[KV_BINDING];
  const now = Math.floor(Date.now() / 1000);
  let ts = [];
  const stored = await kv.get(key, { type: 'text' });
  if (stored) {
    try { const p = JSON.parse(stored); if (Array.isArray(p)) ts = p.filter(t => t > now - windowSec); } catch {}
  }
  if (ts.length >= limit) return { retryAfter: Math.max(1, ts[0] + windowSec - now) };
  ts.push(now);
  // KV's minimum TTL is 60 seconds.
  await kv.put(key, JSON.stringify(ts), { expirationTtl: Math.max(60, windowSec * 2) });
  return null;
}

function tooMany(rl, cors) {
  return respond({ error: 'Too many requests — try again later', retryAfter: rl.retryAfter },
    429, { ...cors, 'Retry-After': String(rl.retryAfter) });
}

// ── HMAC signing (mirrors js/auth.js exactly) ──────────────────────────────

async function deriveHmacKey(secret) {
  const enc    = new TextEncoder();
  const keyMat = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HKDF' }, false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(HMAC_SALT), info: enc.encode('request-signing') },
    keyMat,
    { name: 'HMAC', hash: 'SHA-256' },
    false, ['sign', 'verify']
  );
}

// `secret` is the signing key; `msgToken` is the account named in the signed
// message. Same value for token accounts; for Google accounts the secret is
// the minted write key and the message names `google:{sub}`.
async function verifyHmac(request, secret, body, msgToken) {
  const token     = msgToken === undefined ? secret : msgToken;
  const timestamp = request.headers.get('X-Timestamp') || '';
  const signature = request.headers.get('X-Signature') || '';
  if (!timestamp || !signature) return { ok: false, reason: 'Missing HMAC headers' };
  if (Math.abs(Date.now() - parseInt(timestamp, 10)) > 5 * 60 * 1000)
    return { ok: false, reason: 'Timestamp expired' };

  const enc       = new TextEncoder();
  const bodyHash  = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(body || ''))))
    .map(b => b.toString(16).padStart(2, '0')).join('');
  const message   = `${request.method.toUpperCase()}:${token}:${timestamp}:${bodyHash}`;
  try {
    const key      = await deriveHmacKey(secret);
    const sigBytes = Uint8Array.from(atob(signature.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const valid    = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(message));
    return valid ? { ok: true } : { ok: false, reason: 'Invalid signature' };
  } catch { return { ok: false, reason: 'Verification error' }; }
}

// ── Write keys (Google accounts) ───────────────────────────────────────────
// Google ID tokens last about an hour. Rather than make every write depend on
// one, Google proves identity once and the Worker hands back a random
// per-account secret that signs writes from then on. It can't be derived from
// `google:{sub}`, because `sub` isn't secret.

function writeKeyId(token) { return `wkey:${token}`; }

function newWriteKey() {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return [...b].map(x => x.toString(16).padStart(2, '0')).join('');
}

async function getWriteKey(env, token) {
  return await env[KV_BINDING].get(writeKeyId(token), { type: 'text' });
}

async function mintWriteKey(env, token) {
  const existing = await getWriteKey(env, token);
  if (existing) return existing;
  const key = newWriteKey();
  await env[KV_BINDING].put(writeKeyId(token), key);
  return key;
}

async function checkAuth(request, token, cors, body, env) {
  const deny = (msg, status = 401) => ({ ok: false, res: respond({ error: msg }, status, cors) });
  const google = token.startsWith('google:');

  if (!google || request.headers.get('X-Signature')) {
    const key = await getWriteKey(env, token);
    if (!key) return deny(google ? 'No write key — sign in again' : 'Account not registered');
    const hmac = await verifyHmac(request, key, body, token);
    return hmac.ok ? { ok: true } : deny(`Auth failed: ${hmac.reason}`);
  }
  // Bearer fallback: the first read after Google sign-in, before a write key
  // exists on this device.
  const authHeader = request.headers.get('Authorization') || '';
  const idToken    = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!idToken) return deny('Authorization required');
  const payload = await verifyGoogleJWT(idToken, env.GOOGLE_CLIENT_ID);
  if (!payload) return deny('Invalid or expired Google token');
  if (token !== `google:${payload.sub}`) return deny('Token mismatch', 403);
  return { ok: true };
}

// ── Google JWT (RS256) ─────────────────────────────────────────────────────

async function verifyGoogleJWT(idToken, clientId) {
  if (!clientId || typeof idToken !== 'string') return null;
  try {
    const parts = idToken.split('.');
    if (parts.length !== 3) return null;
    const dec     = s => JSON.parse(atob(s.replace(/-/g, '+').replace(/_/g, '/')));
    const header  = dec(parts[0]);
    const payload = dec(parts[1]);
    const now     = Math.floor(Date.now() / 1000);
    if (payload.exp < now) return null;
    if (payload.aud !== clientId) return null;
    if (!['accounts.google.com', 'https://accounts.google.com'].includes(payload.iss)) return null;
    if (!payload.sub) return null;

    const jwksRes = await fetch('https://www.googleapis.com/oauth2/v3/certs', { cf: { cacheTtl: 3600 } });
    if (!jwksRes.ok) return null;
    const jwks = await jwksRes.json();
    const jwk  = jwks.keys?.find(k => k.kid === header.kid);
    if (!jwk) return null;

    const cryptoKey    = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const sig          = Uint8Array.from(atob(parts[2].replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, sig, signingInput)) return null;

    return { sub: payload.sub, email: payload.email || null, name: payload.name || null, picture: payload.picture || null };
  } catch (e) {
    console.error('[Auth] verifyGoogleJWT:', e);
    return null;
  }
}

// ── Auth routes ────────────────────────────────────────────────────────────

async function readIdToken(request) {
  try { return (await request.json())?.idToken || null; } catch { return null; }
}

async function handleAuth(url, method, request, env, cors, ip) {
  const kv = env[KV_BINDING];

  if (url.pathname === '/auth/config' && method === 'GET') {
    return respond({ googleClientId: env.GOOGLE_CLIENT_ID || '' }, 200, cors);
  }

  // Everything below is IP rate-limited; boot-time verifies get their own,
  // larger budget so app restarts can never starve a real sign-in.
  const isVerify = url.pathname === '/auth/verify';
  const rl = await slidingLimit(env, `rl:${isVerify ? 'verify' : 'auth'}:${ip}`,
    isVerify ? VERIFY_RATE_LIMIT : AUTH_RATE_LIMIT, AUTH_RATE_LIMIT_WIN);
  if (rl) return tooMany(rl, cors);

  if (method !== 'POST') return null;

  if (url.pathname === '/auth/google' || url.pathname === '/auth/verify'
      || url.pathname === '/auth/writekey' || url.pathname === '/auth/revokekeys') {
    const idToken = await readIdToken(request);
    if (!idToken) return respond({ error: 'idToken required' }, 400, cors);
    const p = await verifyGoogleJWT(idToken, env.GOOGLE_CLIENT_ID);
    if (!p) return respond({ ok: false, error: 'Invalid or expired Google token' }, 401, cors);
    const token = `google:${p.sub}`;

    if (url.pathname === '/auth/google')     return respond({ ok: true, kvKey: token, profile: p }, 200, cors);
    if (url.pathname === '/auth/verify')     return respond({ ok: true, profile: p }, 200, cors);
    if (url.pathname === '/auth/writekey')   return respond({ ok: true, writeKey: await mintWriteKey(env, token) }, 200, cors);
    await kv.delete(writeKeyId(token));
    return respond({ ok: true }, 200, cors);
  }

  // POST /auth/register — a token account registers the signing key it
  // derives from its token. First registration wins; repeating it is a no-op.
  if (url.pathname === '/auth/register') {
    let body;
    try { body = JSON.parse(await readBodyText(request) || ''); } catch { return respond({ error: 'Invalid JSON' }, 400, cors); }
    const { accountId, authKey } = body || {};
    if (!isFingerprintId(accountId || '') || !/^[0-9a-f]{64}$/.test(authKey || ''))
      return respond({ error: 'Invalid accountId or authKey' }, 400, cors);
    if (await kv.get(`migrated:${accountId}`, { type: 'text' }))
      return respond({ migrated: true, authMethod: 'google' }, 410, { ...cors, 'X-Account-Migrated': 'google' });
    const existing = await getWriteKey(env, accountId);
    if (existing && existing !== authKey) return respond({ error: 'Account already registered' }, 409, cors);
    if (!existing) await kv.put(writeKeyId(accountId), authKey);
    return respond({ ok: true }, 200, cors);
  }

  // POST /auth/migrate — token → Google, one way. The caller has to prove they
  // hold the old token (HMAC over the body), not just any Google account.
  if (url.pathname === '/auth/migrate') {
    const bodyText = await readBodyText(request);
    if (!bodyText) return respond({ error: 'Invalid body' }, 400, cors);
    let body;
    try { body = JSON.parse(bodyText); } catch { return respond({ error: 'Invalid JSON' }, 400, cors); }

    const { idToken, oldId } = body || {};
    if (!idToken || !oldId) return respond({ error: 'idToken and oldId required' }, 400, cors);
    if (!isFingerprintId(oldId)) return respond({ error: 'Invalid account id' }, 400, cors);

    const p = await verifyGoogleJWT(idToken, env.GOOGLE_CLIENT_ID);
    if (!p) return respond({ error: 'Invalid or expired Google token' }, 401, cors);

    const oldKey = await getWriteKey(env, oldId);
    const hmac   = oldKey ? await verifyHmac(request, oldKey, bodyText, oldId) : { ok: false };
    if (!hmac.ok) return respond({ error: 'Cannot verify ownership of source account' }, 401, cors);

    const kvKey = `google:${p.sub}`;
    if (await kv.get(`user:${kvKey}:profile`, { type: 'text' }))
      return respond({ error: 'A Reverie account already exists for this Google account. Sign in with Google instead.' }, 409, cors);

    const doc = await kv.get(`user:${oldId}:profile`, { type: 'text' });
    if (!doc) return respond({ error: 'Source account not found' }, 404, cors);
    let prof;
    try { prof = JSON.parse(doc); } catch { return respond({ error: 'Source account is unreadable' }, 500, cors); }

    // The document is encrypted, so only the plain envelope field changes and
    // the passphrase keeps working. Connections with other people are tied to
    // the person's own key inside the document, so they carry over untouched.
    prof.authMethod = 'google';
    prof.lastModified = Date.now();
    await kv.put(`user:${kvKey}:profile`, JSON.stringify(prof), { expirationTtl: KV_TTL });
    await kv.delete(`user:${oldId}:profile`);
    await kv.delete(writeKeyId(oldId));
    // Other devices still on the old token get a 410 and are sent to Google sign-in.
    await kv.put(`migrated:${oldId}`, kvKey, { expirationTtl: MIGRATED_TTL });

    return respond({ ok: true, kvKey, profile: p }, 200, cors);
  }

  return null;
}

// ── Storage: one encrypted document per account ────────────────────────────

async function handleStorage(request, env, pathname, cors) {
  const kv = env[KV_BINDING];
  const [, rawId, key, extra] = pathname.split('/').filter(Boolean);
  let id = '';
  try { id = decodeURIComponent(rawId || ''); } catch {}
  if (!isValidAccount(id) || key !== 'profile' || extra) return respond({ error: 'Not found' }, 404, cors);

  const rl = memoryLimit(`s:${id}`, RATE_LIMIT, RATE_LIMIT_WINDOW);
  if (rl) return tooMany(rl, cors);

  // A token account that was upgraded to Google stops working everywhere.
  if (isFingerprintId(id) && await kv.get(`migrated:${id}`, { type: 'text' }))
    return respond({ migrated: true, authMethod: 'google' }, 410, { ...cors, 'X-Account-Migrated': 'google' });

  const method = request.method.toUpperCase();
  const kvKey  = `user:${id}:profile`;

  if (method === 'GET') {
    const auth = await checkAuth(request, id, cors, '', env);
    if (!auth.ok) return auth.res;
    const value = await kv.get(kvKey, { type: 'text' });
    if (value === null) return respond({ error: 'Not found' }, 404, cors);
    return respond(`{"value":${value}}`, 200, cors);
  }

  if (method === 'PUT') {
    const bodyText = await readBodyText(request);
    if (bodyText === null) return respond({ error: 'Invalid or oversized body' }, 400, cors);
    const auth = await checkAuth(request, id, cors, bodyText, env);
    if (!auth.ok) return auth.res;
    let doc;
    try { doc = JSON.parse(bodyText); } catch { return respond({ error: 'Invalid JSON' }, 400, cors); }
    // Refuse anything that isn't sealed, so a client bug can't upload plain text.
    if (doc?.format !== 'reverie-e2e-v1' || typeof doc.data?.ct !== 'string') return respond({ error: 'Not an encrypted document' }, 400, cors);
    await kv.put(kvKey, JSON.stringify(doc), { expirationTtl: KV_TTL });
    return respond({ ok: true }, 200, cors);
  }

  return respond({ error: 'Method not allowed' }, 405, cors);
}

// ── People: invites, connections, inboxes ──────────────────────────────────
// Each account carries its own "person" key pair inside its encrypted
// document. The person id is a hash of that public key and people requests are
// signed with it, so the Worker can check who's asking without keeping any
// table of accounts — and a token → Google upgrade changes nothing here.
//
//   invite:{id}                              sealed invite (one week)
//   link:{to}:{from}                         "from" may deliver to "to"
//   inbox:{to}:{from}:{kind}.{id}.{rev}      sealed delivery, until collected
//
// Everything sealed is unreadable to the Worker: invites are locked with a key
// that exists only in the link, memories with a key only the two people share.

const isPerson = p => /^p1[A-Za-z0-9_-]{43}$/.test(p || '');
const b64uDec  = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const b64uEnc  = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Must match personHeaders() in js/people.js.
async function verifyPerson(request, path, body) {
  try {
    const pub = b64uDec(request.headers.get('X-Person-Key') || '');
    const ts  = request.headers.get('X-Timestamp') || '';
    const sig = b64uDec(request.headers.get('X-Signature') || '');
    if (pub.length !== 65 || !(Math.abs(Date.now() - Number(ts)) <= 5 * 60 * 1000)) return null;
    const enc  = new TextEncoder();
    const hash = b64uEnc(await crypto.subtle.digest('SHA-256', enc.encode(body || '')));
    const key  = await crypto.subtle.importKey('raw', pub, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const ok   = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig,
      enc.encode(`${request.method.toUpperCase()}:${path}:${ts}:${hash}`));
    return ok ? 'p1' + b64uEnc(await crypto.subtle.digest('SHA-256', pub)) : null;
  } catch { return null; }
}

const isSealed = v => !!v && typeof v.iv === 'string' && typeof v.ct === 'string';

async function handlePeople(request, env, path, cors, ip) {
  const kv     = env[KV_BINDING];
  const method = request.method.toUpperCase();
  const parts  = path.split('/').filter(Boolean);         // ['people', what, arg, action]
  const [, what, arg, action] = parts;
  const bad    = (msg, status = 400) => respond({ error: msg }, status, cors);

  const rlIp = memoryLimit(`p:${ip}`, RATE_LIMIT * 2, RATE_LIMIT_WINDOW);
  if (rlIp) return tooMany(rlIp, cors);

  let bodyText = '', body = {};
  if (method === 'POST') {
    bodyText = await readBodyText(request);
    if (bodyText === null || bodyText.length > MAX_SHARE_SIZE) return bad('Invalid or oversized body');
    try { body = JSON.parse(bodyText); } catch { return bad('Invalid JSON'); }
    if (!body || typeof body !== 'object') return bad('Invalid JSON');
  }
  const me = await verifyPerson(request, path, bodyText);
  if (!me) return bad('Invalid signature', 401);

  if (what === 'invite') {
    const id = arg || body.id;
    if (!/^[A-Za-z0-9_-]{22}$/.test(id || '')) return bad('Invalid invite');
    const key = `invite:${id}`;

    if (method === 'POST' && !arg) {
      if (!isSealed(body.sealed)) return bad('Invalid invite');
      if (await kv.get(key, { type: 'text' })) return bad('Invite already exists', 409);
      await kv.put(key, JSON.stringify({ from: me, sealed: body.sealed }), { expirationTtl: INVITE_TTL });
      return respond({ ok: true }, 200, cors);
    }

    let inv = null;
    try { inv = JSON.parse(await kv.get(key, { type: 'text' }) || 'null'); } catch {}
    if (!inv) return bad('This invite has expired or was cancelled', 404);

    if (method === 'DELETE' && !action) {
      if (inv.from !== me) return bad('Not your invite', 403);
      await kv.delete(key);
      return respond({ ok: true }, 200, cors);
    }
    // One person per invite. The same person may retry after a dropped reply.
    if (inv.usedBy && inv.usedBy !== me) return bad('This invite has already been used', 410);

    if (method === 'GET' && !action) return respond({ from: inv.from, sealed: inv.sealed }, 200, cors);

    if (method === 'POST' && action === 'accept') {
      if (inv.from === me) return bad('That’s your own invite', 409);
      if (!isSealed(body.sealed)) return bad('Invalid reply');
      await kv.put(key, JSON.stringify({ ...inv, usedBy: me }), { expirationTtl: 60 * 60 * 24 });
      await kv.put(`link:${inv.from}:${me}`, '1');
      await kv.put(`link:${me}:${inv.from}`, '1');
      await kv.put(`inbox:${inv.from}:${me}:hello.${id}.0`,
        JSON.stringify({ kind: 'hello', id, rev: 0, sealed: body.sealed }), { expirationTtl: INVITE_TTL * 2 });
      return respond({ ok: true }, 200, cors);
    }
    return bad('Method not allowed', 405);
  }

  if (what === 'share' && method === 'POST') {
    const { id, rev, sealed } = body;
    if (!isPerson(arg) || !/^[a-z0-9]{8,40}$/.test(id || '') || !Number.isSafeInteger(rev) || rev < 1 || !isSealed(sealed)) return bad('Invalid memory');
    if (!await kv.get(`link:${arg}:${me}`, { type: 'text' })) return bad('Not connected', 403);
    // The version is part of the name, so a newer edit never overwrites an
    // older one that's being collected at the same moment.
    await kv.put(`inbox:${arg}:${me}:memory.${id}.${rev}`,
      JSON.stringify({ kind: 'memory', id, rev, sealed }), { expirationTtl: KV_TTL });
    return respond({ ok: true }, 200, cors);
  }

  if (what === 'inbox') {
    const prefix = `inbox:${me}:`;
    if (method === 'GET') {
      const list  = await kv.list({ prefix, limit: INBOX_PAGE });
      const items = await Promise.all(list.keys.map(async k => {
        try {
          const v = JSON.parse(await kv.get(k.name, { type: 'text' }));
          const name = k.name.slice(prefix.length);
          return v && { name, from: name.split(':')[0], ...v };
        } catch { return null; }
      }));
      return respond({ items: items.filter(Boolean), more: !list.list_complete }, 200, cors);
    }
    if (method === 'POST' && arg === 'ack') {
      const names = Array.isArray(body.names) ? body.names.slice(0, INBOX_PAGE) : [];
      await Promise.all(names.filter(n => typeof n === 'string' && n.length < 300).map(n => kv.delete(prefix + n)));
      return respond({ ok: true }, 200, cors);
    }
  }

  if (what === 'link' && method === 'DELETE' && isPerson(arg)) {
    await kv.delete(`link:${me}:${arg}`);
    await kv.delete(`link:${arg}:${me}`);
    return respond({ ok: true }, 200, cors);
  }

  return bad('Not found', 404);
}

// ── Body helper ────────────────────────────────────────────────────────────

async function readBodyText(request) {
  const cl = parseInt(request.headers.get('Content-Length') || '0', 10);
  if (cl > MAX_BODY_SIZE) return null;
  try {
    const text = await request.text();
    return text.length > MAX_BODY_SIZE ? null : text;
  } catch { return null; }
}

// ── Entry point ────────────────────────────────────────────────────────────

export default {
  async fetch(request, env) {
    const url    = new URL(request.url);
    const method = request.method.toUpperCase();
    const ip     = request.headers.get('CF-Connecting-IP') || '0.0.0.0';

    // Health check — open CORS, no auth (the setup wizard checks the app name).
    if (method === 'GET' && (url.pathname === '/' || url.pathname === '/ping')) {
      return new Response(JSON.stringify({ ok: true, ts: Date.now(), app: 'Reverie' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*' },
      });
    }

    const allowedOrigins = (env.ALLOWED_ORIGINS || '').split(',').map(o => o.trim().replace(/\/+$/, '')).filter(Boolean);
    const origin = getAllowedOrigin(request, allowedOrigins);
    if (!origin) return respond({ error: 'Forbidden — origin not in ALLOWED_ORIGINS' }, 403);
    const cors = buildCors(origin);
    if (method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (!env[KV_BINDING]) return respond({ error: `KV binding ${KV_BINDING} is missing` }, 500, cors);

    try {
      const path = url.pathname.replace(/\/$/, '');
      if (path.startsWith('/auth/')) {
        const r = await handleAuth(url, method, request, env, cors, ip);
        if (r) return r;
      }
      if (path.startsWith('/storage/')) return await handleStorage(request, env, path, cors);
      if (path.startsWith('/people/'))  return await handlePeople(request, env, path, cors, ip);
      return respond({ error: 'Not found' }, 404, cors);
    } catch (err) {
      console.error('Worker error:', err);
      return respond({ error: 'Internal server error' }, 500, cors);
    }
  },
};
