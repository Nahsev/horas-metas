// API de Horas para mis metas: cuentas con usuario y contraseña, y guardado de los datos en MongoDB Atlas.
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { MongoClient } = require('mongodb');

const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET;
const ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://nahsev.github.io').split(',').map(s => s.trim()).filter(Boolean);

if (!JWT_SECRET || JWT_SECRET.length < 32) { console.error('Falta JWT_SECRET (mínimo 32 caracteres).'); process.exit(1); }

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(cors({ origin: (o, cb) => cb(null, !o || ORIGINS.includes(o)), methods: ['GET', 'POST', 'PUT'], allowedHeaders: ['Content-Type', 'Authorization'], maxAge: 86400 }));
app.use(express.json({ limit: '1mb' }));

let users = null;
async function db() {
  if (users) return users;
  if (!MONGODB_URI) throw Object.assign(new Error('La base de datos no está configurada.'), { status: 503 });
  const client = new MongoClient(MONGODB_URI, { serverSelectionTimeoutMS: 10000 });
  await client.connect();
  users = client.db(process.env.DB_NAME || 'horas').collection('users');
  await users.createIndex({ username: 1 }, { unique: true });
  return users;
}

// Límite simple de intentos de login/registro por IP (en memoria)
const hits = new Map();
function limited(ip) {
  const now = Date.now(), w = 15 * 60 * 1000, max = 20;
  const arr = (hits.get(ip) || []).filter(t => now - t < w);
  arr.push(now); hits.set(ip, arr);
  if (hits.size > 5000) for (const [k, v] of hits) if (!v.some(t => now - t < w)) hits.delete(k);
  return arr.length > max;
}

const USER_RE = /^[a-z0-9._-]{3,30}$/;
function cleanUser(u) { return String(u || '').trim().toLowerCase(); }
function token(u) { return jwt.sign({ sub: String(u._id), u: u.username }, JWT_SECRET, { expiresIn: '180d' }); }
function auth(req, res, next) {
  const m = /^Bearer (.+)$/.exec(req.get('authorization') || '');
  if (!m) return res.status(401).json({ error: 'Tenés que entrar con tu usuario.' });
  try { req.user = jwt.verify(m[1], JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Tu sesión venció. Entrá de nuevo.' }); }
}
const wrap = fn => (req, res, next) => fn(req, res).catch(next);

app.get('/', (req, res) => res.json({ ok: true, app: 'horas-metas-api' }));
app.get('/health', (req, res) => res.json({ ok: true }));

app.post('/api/register', wrap(async (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: 'Demasiados intentos. Probá en unos minutos.' });
  const username = cleanUser(req.body.username), password = String(req.body.password || '');
  if (!USER_RE.test(username)) return res.status(400).json({ error: 'El usuario tiene que tener entre 3 y 30 letras, números, puntos, guiones o guiones bajos.' });
  if (password.length < 6) return res.status(400).json({ error: 'La contraseña tiene que tener al menos 6 caracteres.' });
  const col = await db();
  const doc = { username, passHash: await bcrypt.hash(password, 10), data: null, saved: 0, createdAt: new Date() };
  try { const r = await col.insertOne(doc); doc._id = r.insertedId; }
  catch (e) { if (e.code === 11000) return res.status(409).json({ error: 'Ese usuario ya existe. Elegí otro o entrá con tu contraseña.' }); throw e; }
  res.status(201).json({ token: token(doc), username, data: null, saved: 0 });
}));

app.post('/api/login', wrap(async (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: 'Demasiados intentos. Probá en unos minutos.' });
  const username = cleanUser(req.body.username), password = String(req.body.password || '');
  const col = await db();
  const u = await col.findOne({ username });
  if (!u || !(await bcrypt.compare(password, u.passHash))) return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
  res.json({ token: token(u), username, data: u.data, saved: u.saved || 0 });
}));

app.get('/api/data', auth, wrap(async (req, res) => {
  const col = await db();
  const u = await col.findOne({ username: req.user.u }, { projection: { data: 1, saved: 1 } });
  if (!u) return res.status(401).json({ error: 'La cuenta ya no existe.' });
  res.json({ data: u.data, saved: u.saved || 0 });
}));

// Guarda si lo que llega es más nuevo que lo guardado; si no, devuelve lo guardado (409)
app.put('/api/data', auth, wrap(async (req, res) => {
  const data = req.body.data, saved = Number(req.body.saved) || 0;
  if (!data || typeof data !== 'object' || !Array.isArray(data.goals)) return res.status(400).json({ error: 'Datos inválidos.' });
  const col = await db();
  const r = await col.findOneAndUpdate(
    { username: req.user.u, $or: [{ saved: { $lte: saved } }, { saved: { $exists: false } }] },
    { $set: { data, saved, updatedAt: new Date() } },
    { returnDocument: 'after', projection: { saved: 1 } });
  if (r) return res.json({ ok: true, saved });
  const cur = await col.findOne({ username: req.user.u }, { projection: { data: 1, saved: 1 } });
  if (!cur) return res.status(401).json({ error: 'La cuenta ya no existe.' });
  res.status(409).json({ data: cur.data, saved: cur.saved });
}));

// Precio de un producto de Venex (solo venex.com.ar, para no usar el servidor como proxy de cualquier cosa)
const priceCache = new Map();
function venexUrl(u) {
  try { const x = new URL(String(u || '').trim()); return (x.protocol === 'https:' || x.protocol === 'http:') && /(^|\.)venex\.com\.ar$/i.test(x.hostname) ? 'https://www.venex.com.ar' + x.pathname : null; }
  catch { return null; }
}
function toNum(t) { const n = Number(String(t).replace(/\s/g, '').replace(/\./g, '').replace(',', '.')); return isFinite(n) && n > 0 ? n : null; }
function parseVenex(html) {
  const dec = s => s.replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&#39;/g, "'").replace(/&nbsp;/g, ' ').replace(/\s+/g, ' ').trim();
  let name = null, price = null, m;
  for (const blk of html.matchAll(/<script[^>]+application\/ld\+json[^>]*>([\s\S]*?)<\/script>/gi)) {
    try {
      const arr = [].concat(JSON.parse(blk[1]));
      for (const j of arr.flatMap(x => x['@graph'] || [x])) {
        if (/product/i.test(j['@type'] || '')) {
          name = name || j.name;
          const o = [].concat(j.offers || [])[0];
          if (o && !price) price = Number(o.price || o.lowPrice) || null;
        }
      }
    } catch {}
  }
  if (!price && (m = /itemprop=["']price["'][^>]*content=["']([\d.,]+)/i.exec(html))) price = Number(m[1].replace(',', '.')) || null;
  if (!price && (m = /product:price:amount["'][^>]*content=["']([\d.,]+)/i.exec(html))) price = Number(m[1].replace(',', '.')) || null;
  const text = dec(html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' '));
  if (!price && (m = /Precio especial[^$]{0,80}\$\s*([\d.]+(?:,\d+)?)/i.exec(text))) price = toNum(m[1]);
  if (!price && (m = /\$\s*(\d{1,3}(?:\.\d{3})+)(?!\d)/.exec(text))) price = toNum(m[1]);
  if (!name && (m = /<meta[^>]+property=["']og:title["'][^>]*content=["']([^"']+)/i.exec(html))) name = dec(m[1]);
  if (!name && (m = /<h1[^>]*>([\s\S]*?)<\/h1>/i.exec(html))) name = dec(m[1].replace(/<[^>]+>/g, ' '));
  const stock = /sin stock|agotado/i.test(text) ? false : (/en stock/i.test(text) ? true : null);
  return { name: name ? String(name).slice(0, 120) : null, price, stock };
}
app.get('/api/price', wrap(async (req, res) => {
  const url = venexUrl(req.query.url);
  if (!url) return res.status(400).json({ error: 'Por ahora solo funciona con links de venex.com.ar.' });
  const hit = priceCache.get(url);
  if (hit && Date.now() - hit.at < 60 * 60 * 1000) return res.json(hit.data);
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), 15000);
  let r;
  try { r = await fetch(url, { signal: ctl.signal, redirect: 'follow', headers: { 'User-Agent': 'Mozilla/5.0 (compatible; horas-metas/1.0)', 'Accept-Language': 'es-AR' } }); }
  catch { return res.status(502).json({ error: 'No pude abrir la página de Venex. Probá de nuevo en un rato.' }); }
  finally { clearTimeout(t); }
  if (!r.ok) return res.status(502).json({ error: r.status === 404 ? 'Ese producto ya no existe en Venex.' : 'Venex no respondió bien (' + r.status + ').' });
  const html = (await r.text()).slice(0, 3_000_000);
  const data = Object.assign({ url, at: Date.now() }, parseVenex(html));
  if (!data.price) return res.status(422).json({ error: 'No encontré el precio en esa página de Venex.' });
  priceCache.set(url, { at: Date.now(), data });
  if (priceCache.size > 500) priceCache.delete(priceCache.keys().next().value);
  res.json(data);
}));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ error: err.status === 503 ? err.message : 'Error del servidor. Probá de nuevo en un rato.' });
});

app.listen(PORT, () => console.log('API escuchando en el puerto ' + PORT));
