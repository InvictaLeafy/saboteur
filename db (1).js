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
const isOwner = w => !!w && !w.g && w.u.toLowerCase() === 'orochium';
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
    const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    const who = read(b.token), id_ = who ? who.uid : '-';
    const [ipBan, ban, muted, role, version] = await redis('MGET', 'gs:ipban:' + ip, 'gs:ban:' + id_, 'gs:mute:' + id_, 'gs:role:' + id_, 'gs:v');
    if (ipBan || ban) return res.status(403).json({ error: 'You are banned.', banned: true, until: ipBan ? 0 : Number(ban) });
    if (b.op === 'check') return res.json({ ok: true });

    if (b.op === 'guest') {
      await limit(req, 'auth', 10);
      const uid = crypto.randomUUID();
      await redis('SET', 'gs:ip:' + uid, ip);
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
      await redis('SET', 'gs:ip:' + acc.uid, ip);
      return res.json({ token: token({ uid: acc.uid, u: acc.u, g: false }) });
    }

    if (!who) return res.status(401).json({ error: 'Log in again.' });
    const mine = `data/users/${who.uid}/`;

    if (b.op === 'sync') {
      const v = Number(version || 0);
      if (b.v === -1) await redis('SET', 'gs:ip:' + who.uid, ip);
      const out = { v, uid: who.uid, u: who.u, g: who.g, role: isOwner(who) ? 'owner' : role || '', muted: Number(muted || 0) };
      if (v !== b.v) {
        const all = await redis('HGETALL', 'gs');
        out.docs = {};
        for (let i = 0; i < all.length; i += 2)
          if (!all[i].startsWith('data/') || all[i].startsWith(mine)) out.docs[all[i]] = JSON.parse(all[i + 1]).data;
      }
      return res.json(out);
    }

    await limit(req, 'write', 40);
    if (b.op === 'mod') {
      const { action, target } = b, days = Number(b.days), owner = isOwner(who);
      if (!owner && !(role === 'mod' && action === 'mute')) fail('Not allowed.');
      if (!/^[0-9a-f-]{36}$/.test(target) || target === who.uid) fail('Pick another user.');
      const profile = JSON.parse(await redis('HGET', 'gs', 'profiles/' + target) || 'null');
      if (!profile) fail('No such user.');
      if (profile.data.u.toLowerCase() === 'orochium') fail('The owner can’t be moderated.');
      if (!owner && await redis('GET', 'gs:role:' + target)) fail('Mods can’t mute other mods.');
      if ((action === 'mute' || action === 'ban') && !(Number.isInteger(days) && days >= 1 && days <= 30)) fail('Pick 1 to 30 days.');
      const theirIp = await redis('GET', 'gs:ip:' + target);
      if (action === 'mute' || action === 'ban') await redis('SET', `gs:${action}:${target}`, Date.now() + days * 864e5, 'EX', days * 86400);
      else if (action === 'unmute') await redis('DEL', 'gs:mute:' + target);
      else if (action === 'ipban') {
        if (!theirIp || theirIp === ip) fail('Can’t IP ban: no address, or it is the same as yours.');
        await redis('SET', 'gs:ipban:' + theirIp, target);
        await redis('SET', 'gs:ban:' + target, 0);
      } else if (action === 'unban') await redis('DEL', 'gs:ban:' + target, 'gs:ipban:' + theirIp);
      else if (action === 'mod') await redis('SET', 'gs:role:' + target, 'mod');
      else if (action === 'unmod') await redis('DEL', 'gs:role:' + target);
      else fail('Unknown action.');
      return res.json({ ok: true });
    }
    const path = String(b.path || '');
    const [coll, id] = path.split('/');
    const old = JSON.parse(await redis('HGET', 'gs', path) || 'null');
    if (b.op === 'delete') {
      if (!old || !(isOwner(who) || (old.owner === who.uid && !muted))) fail('Not allowed.');
      await redis('HDEL', 'gs', path);
    } else if (b.op === 'set') {
      const d = b.data;
      if (!isObj(d) || JSON.stringify(d).length > 250000) fail('That is too big to save.');
      const own = path === `${coll}/${who.uid}` && (coll === 'profiles' || coll === 'votes');
      const post = /^(messages|polls)\/[0-9a-f-]{36}$/.test(path) && !old;
      if (!own && !post && path !== mine + 'look') fail('Not allowed.');
      if (muted && (post || coll === 'profiles')) fail('You are muted.');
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
