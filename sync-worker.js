// Piano Studio sync: account personale, password con PBKDF2, sessioni opache, dati per utente in KV.
const ORIGIN = 'https://chiara736.github.io';
const enc = new TextEncoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function sha256hex(text) {
  const h = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(h)].map(x => x.toString(16).padStart(2, '0')).join('');
}
const PBKDF2_ITERATIONS = 100000; // limite Cloudflare Workers: oltre -> errore server
async function hashPassword(password, saltB64, iterations = PBKDF2_ITERATIONS) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations: Math.min(iterations || PBKDF2_ITERATIONS, 100000) }, key, 256);
  return b64(bits);
}
function json(data, status = 200, origin = ORIGIN) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS',
      'Cache-Control': 'no-store'
    }
  });
}
async function makeSession(env, email) {
  const token = b64(crypto.getRandomValues(new Uint8Array(32)).buffer).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  await env.PIANO_KV.put('session:' + await sha256hex(token), email, { expirationTtl: 60 * 60 * 24 * 90 });
  return token;
}
async function authEmail(env, req) {
  const h = req.headers.get('Authorization') || '';
  if (!h.startsWith('Bearer ')) return null;
  return env.PIANO_KV.get('session:' + await sha256hex(h.slice(7)));
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const origin = req.headers.get('Origin') || '';
    if (req.method === 'OPTIONS') return json({}, 204, origin === ORIGIN ? ORIGIN : ORIGIN);
    if (origin && origin !== ORIGIN) return json({ error: 'Origine non consentita' }, 403);
    try {
      if (url.pathname === '/' && req.method === 'GET') return json({ ok: true, service: 'piano-studio-sync' });
      const body = req.method === 'GET' ? {} : await req.json().catch(() => ({}));
      if (url.pathname === '/register' && req.method === 'POST') {
        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 8)
          return json({ error: 'Email valida e password di almeno 8 caratteri' }, 400);
        if (!env.INVITE_CODE || String(body.invite || '') !== env.INVITE_CODE)
          return json({ error: 'Codice invito non valido' }, 403);
        if (await env.PIANO_KV.get('user:' + email)) return json({ error: 'Account già esistente: accedi' }, 409);
        const salt = b64(crypto.getRandomValues(new Uint8Array(16)).buffer);
        await env.PIANO_KV.put('user:' + email, JSON.stringify({ salt, hash: await hashPassword(password, salt), iterations: PBKDF2_ITERATIONS, createdAt: Date.now() }));
        return json({ token: await makeSession(env, email), email });
      }
      if (url.pathname === '/login' && req.method === 'POST') {
        const email = String(body.email || '').trim().toLowerCase();
        const raw = await env.PIANO_KV.get('user:' + email);
        if (!raw) return json({ error: 'Account non trovato: crealo con il codice invito' }, 401);
        const user = JSON.parse(raw);
        if (await hashPassword(String(body.password || ''), user.salt, user.iterations) !== user.hash)
          return json({ error: 'Password non corretta' }, 401);
        return json({ token: await makeSession(env, email), email });
      }
      const email = await authEmail(env, req);
      if (!email) return json({ error: 'Accedi di nuovo' }, 401);
      if (url.pathname === '/logout' && req.method === 'POST') {
        const h = req.headers.get('Authorization') || '';
        await env.PIANO_KV.delete('session:' + await sha256hex(h.slice(7)));
        return json({ ok: true });
      }
      if (url.pathname === '/library' && req.method === 'GET') {
        const raw = await env.PIANO_KV.get('library:' + email);
        return json(raw ? JSON.parse(raw) : { scores: [], settings: {}, updatedAt: 0 });
      }
      if (url.pathname === '/library' && req.method === 'PUT') {
        const scores = Array.isArray(body.scores) ? body.scores.slice(0, 50) : [];
        const settings = (body.settings && typeof body.settings === 'object') ? body.settings : {};
        const payload = JSON.stringify({ scores, settings, updatedAt: Date.now() });
        if (payload.length > 2_000_000) return json({ error: 'Archivio troppo grande per la sincronizzazione' }, 413);
        await env.PIANO_KV.put('library:' + email, payload);
        return json({ ok: true, updatedAt: Date.now() });
      }
      return json({ error: 'Non trovato' }, 404);
    } catch (e) {
      return json({ error: 'Errore del server di sincronizzazione' }, 500);
    }
  }
};
