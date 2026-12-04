/* Service worker for the encrypted Pages build: serves the site by decrypting v/<id>.bin on the fly.
   Keys live in IndexedDB as raw bytes (Safari cannot hand a stored CryptoKey to a worker):
     'key'   — the site key, from the password: opens everything (map: v/m.bin)
     'links' — presentation keys, from share links …/cfc/#k=…: each opens one presentation (map: v/<sha(key)>.bin)
   Every map lists its files as [blob id, type, scope] and carries the keys of those scopes.
   Visiting  <site>/?lock  forgets all keys on this device. */
const BASE = new URL('./', self.location).pathname;
let man = null;

const idb = (mode, fn) => new Promise((res, rej) => {
  const o = indexedDB.open('present', 1);
  o.onupgradeneeded = () => o.result.createObjectStore('k');
  o.onerror = () => rej(o.error);
  o.onsuccess = () => { const tx = o.result.transaction('k', mode), r = fn(tx.objectStore('k')); tx.oncomplete = () => res(r && r.result); tx.onerror = () => rej(tx.error); };
});
const isKey = v => typeof CryptoKey !== 'undefined' && v instanceof CryptoKey;
const aes = v => isKey(v) ? v : crypto.subtle.importKey('raw', v, 'AES-GCM', false, ['decrypt']);
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = async raw => [...new Uint8Array(await crypto.subtle.digest('SHA-256', raw))].map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 24);
const open = async (k, buf) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, k, buf.slice(12));
const forget = async () => { man = null; await idb('readwrite', s => { s.delete('key'); s.delete('links'); }).catch(() => {}); };

/* one map, or 'gone' when the key no longer fits (password changed), or null when the network failed */
async function load(file, raw) {
  let r; try { r = await fetch(BASE + 'v/' + file, { cache: 'no-cache' }); } catch (e) { return null; }
  if (r.status === 404) return 'gone';
  if (!r.ok) return null;
  try { return JSON.parse(new TextDecoder().decode(await open(await aes(raw), await r.arrayBuffer()))); } catch (e) { return 'gone'; }
}

async function manifest(fresh) {
  if (man && !fresh) return man;
  const master = await idb('readonly', s => s.get('key')).catch(() => null);
  let links = await idb('readonly', s => s.get('links')).catch(() => null) || [];
  if (!master && !links.length) return (man = null);
  const next = { full: false, files: {}, keys: {} };
  const add = async (m, raw) => {
    for (const [s, k] of Object.entries(m.keys || {})) if (!next.keys[s]) next.keys[s] = await aes(b64(k));
    for (const [p, ent] of Object.entries(m.files)) next.files[p] = ent;
    if (!m.keys) next.keys[''] = await aes(raw);                          // map from an older build: one key for all
  };
  let any = false, failed = false;
  if (master) {
    const m = await load('m.bin', master);
    if (m === 'gone') await idb('readwrite', s => s.delete('key')).catch(() => {});
    else if (m) { await add(m, master); next.full = true; any = true; } else failed = true;
  }
  const keep = [];
  for (const raw of links) {
    const m = await load((await hex(raw)) + '.bin', raw);
    if (m === 'gone') continue;
    keep.push(raw);
    if (m) { await add(m, raw); any = true; } else failed = true;
  }
  if (keep.length !== links.length) await idb('readwrite', s => s.put(keep, 'links')).catch(() => {});
  if (!any) return failed ? man : (man = null);                           // offline: keep what we had
  return (man = next);
}

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => { if (e.data === 'reset') man = null; });

self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (u.origin !== location.origin || e.request.method !== 'GET' || !u.pathname.startsWith(BASE)) return;
  const p = u.pathname.slice(BASE.length);
  if (p.startsWith('v/') || p === 'sw.js' || p === 'robots.txt') return;
  e.respondWith(serve(e.request, u, p));
});

async function serve(req, u, p) {
  if (u.searchParams.has('lock')) { await forget(); return fetch(BASE + 'index.html', { cache: 'no-cache' }); }
  const m = await manifest(req.mode === 'navigate');
  if (!m) return fetch(req);                         // locked: the network gives the gate (index.html / 404.html)
  let path = decodeURIComponent(p);
  if (path === '' || path.endsWith('/')) path += 'index.html';
  const ent = m.files[path];
  if (!ent && m.files[path + '/index.html']) return Response.redirect(u.origin + u.pathname + '/' + u.search + u.hash, 301);
  if (!ent) return m.full ? new Response('Not found', { status: 404, headers: { 'Content-Type': 'text/plain' } })
                          : fetch(req);              // opened by a presentation link only: everything else stays behind the gate
  const r = await fetch(BASE + 'v/' + ent[0] + '.bin');
  if (!r.ok) { man = null; return fetch(req); }     // stale map after a redeploy
  const k = m.keys[ent[2] ?? ''] || m.keys[''];
  const body = await open(k, await r.arrayBuffer());
  return new Response(body, { headers: { 'Content-Type': ent[1], 'X-Robots-Tag': 'noindex, nofollow', 'Cache-Control': 'no-store' } });
}
