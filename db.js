const crypto = require('crypto');
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const KEY = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

async function redis(...cmd) {
  const r = await fetch(URL_, { method: 'POST', headers: { Authorization: 'Bearer ' + KEY }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}
const sign = s => crypto.createHmac('sha256', KEY).update(s).digest('base64url');
const token = who => { const s = Buffer.from(JSON.stringify({ ...who, exp: Date.now() + 30 * 864e5 })).toString('base64url'); return s + '.' + sign(s); };
function read(t = '') {
  const [s, m] = t.split('.');
  if (!m || m.length !== sign(s).length || !crypto.timingSafeEqual(Buffer.from(m), Buffer.from(sign(s)))) return null;
  const w = JSON.parse(Buffer.from(s, 'base64url'));
  return w.exp > Date.now() ? w : null;
}
const hash = (p, salt) => crypto.scryptSync(p, salt, 32).toString('hex');
const isObj = x => x && typeof x === 'object' && !Array.isArray(x);
const isAdmin = w => !w.g && !!process.env.ADMIN_USERNAME && w.u === process.env.ADMIN_USERNAME;
async function limit(req, name, max) {
  const k = `gs:limit:${name}:${req.headers['x-forwarded-for']}`;
  const n = await redis('INCR', k);
  if (n === 1) await redis('EXPIRE', k, 60);
  if (n > max) throw new Error('Slow down and try again in a minute.');
}
const fail = m => { throw new Error(m); };

module.exports = async (req, res) => {
  try {
    if (!URL_ || !KEY) fail('Redis is not connected. Connect it in Vercel, then redeploy.');
    if (req.method !== 'POST') return res.status(405).end();
    const b = req.body || {};

    if (b.op === 'guest') {
      await limit(req, 'auth', 10);
      const uid = crypto.randomUUID();
      return res.json({ token: token({ uid, u: 'guest_' + uid.slice(0, 6), g: true }) });
    }
    if (b.op === 'signup' || b.op === 'login') {
      await limit(req, 'auth', 10);
      const u = String(b.u || ''), pass = String(b.pass || ''), email = String(b.email || '').trim().toLowerCase().slice(0, 100);
      if (!/^\w{3,20}$/.test(u) || u.startsWith('guest_')) fail('Usernames are 3 to 20 letters, numbers or underscores.');
      if (pass.length < 8 || pass.length > 100) fail('Passwords are 8 to 100 characters.');
      const key = u.toLowerCase();
      let acc;
      if (b.op === 'signup') {
        const salt = crypto.randomBytes(16).toString('hex');
        acc = { uid: crypto.randomUUID(), u, email, salt, hash: hash(pass, salt) };
        if (!await redis('HSETNX', 'gs:users', key, JSON.stringify(acc))) fail('That username is taken.');
      } else {
        acc = JSON.parse(await redis('HGET', 'gs:users', key) || 'null');
        if (!acc || acc.email !== email || hash(pass, acc.salt) !== acc.hash) fail('Those details don’t match.');
      }
      return res.json({ token: token({ uid: acc.uid, u: acc.u, g: false }) });
    }

    const who = read(b.token);
    if (!who) return res.status(401).json({ error: 'Log in again.' });
    const mine = `data/users/${who.uid}/`;

    if (b.op === 'sync') {
      const v = Number(await redis('GET', 'gs:v') || 0);
      const out = { v, uid: who.uid, u: who.u, g: who.g, admin: isAdmin(who) };
      if (v !== b.v) {
        const all = await redis('HGETALL', 'gs');
        out.docs = {};
        for (let i = 0; i < all.length; i += 2)
          if (!all[i].startsWith('data/') || all[i].startsWith(mine)) out.docs[all[i]] = JSON.parse(all[i + 1]).data;
      }
      return res.json(out);
    }

    await limit(req, 'write', 40);
    const path = String(b.path || '');
    const [coll, id] = path.split('/');
    const old = JSON.parse(await redis('HGET', 'gs', path) || 'null');
    if (b.op === 'delete') {
      if (!old || !(old.owner === who.uid || isAdmin(who))) fail('Not allowed.');
      await redis('HDEL', 'gs', path);
    } else if (b.op === 'set') {
      const d = b.data;
      if (!isObj(d) || JSON.stringify(d).length > 250000) fail('That is too big to save.');
      const own = path === `${coll}/${who.uid}` && (coll === 'profiles' || coll === 'votes');
      const post = /^(messages|polls)\/[0-9a-f-]{36}$/.test(path) && !old;
      if (!own && !post && path !== mine + 'look') fail('Not allowed.');
      if (post) {
        d.by = who.uid; d.ts = Date.now();
        if (coll === 'messages' && !(typeof d.t === 'string' && d.t.length <= 1000 && typeof d.room === 'string')) fail('Bad message.');
        if (coll === 'polls' && !(typeof d.q === 'string' && Array.isArray(d.opts) && d.opts.length <= 6 && d.opts.every(o => typeof o === 'string' && o.length <= 80))) fail('Bad poll.');
      }
      if (coll === 'profiles') d.u = who.u;
      await redis('HSET', 'gs', path, JSON.stringify({ owner: who.uid, data: d }));
      if (post && coll === 'messages') {
        const keys = (await redis('HKEYS', 'gs')).filter(k => k.startsWith('messages/'));
        if (keys.length > 300) {
          const rows = await redis('HMGET', 'gs', ...keys);
          const oldest = keys.map((k, i) => [k, JSON.parse(rows[i]).data.ts]).sort((a, z) => a[1] - z[1]);
          await redis('HDEL', 'gs', ...oldest.slice(0, keys.length - 300).map(x => x[0]));
        }
      }
    } else fail('Unknown request.');
    await redis('INCR', 'gs:v');
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
};
