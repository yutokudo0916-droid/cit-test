// 記録の保存：登録・ログイン・読み書き・削除
const crypto = require('crypto');
const { promisify } = require('util');
const { del } = require('@vercel/blob');
const A = require('./_acct');
const scrypt = promisify(crypto.scrypt);
const MIN = 60000;

const hash = async (pin, salt) => (await scrypt(pin, salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })).toString('hex');
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const me = a => ({ name: a.name, kind: a.kind, k: a.k });

// 当てられやすい番号を断る（同じ数字、1ずつ増減、2〜3けたのくり返し）
function weak(p) {
  if (/^(.)\1+$/.test(p) || /^(..)\1+$/.test(p) || /^(...)\1+$/.test(p)) return true;
  const d = [...p].map(c => c.charCodeAt(0)), st = d.slice(1).map((c, i) => c - d[i]);
  return st.every(x => x === 1) || st.every(x => x === -1) || ['1234567890', '0987654321'].some(s => s.includes(p));
}
// 同じ場所からの大量の試行を止める（サーバーが動いている間だけの数え方。本命は下の lock）
const hits = new Map();
function tooMany(req, kind, max, ms) {
  const k = kind + ':' + (req.headers['x-real-ip'] || ''), now = Date.now();
  if (hits.size > 5000) hits.clear();
  const a = (hits.get(k) || []).filter(t => now - t < ms);
  a.push(now); hits.set(k, a);
  return a.length > max;
}
// 5回まちがえると15分、その後は1回ごとに倍（最長24時間）入れなくする。
// 確かめる前に回数を書くので、同時にたくさん送っても回数をごまかせない
const lockFor = f => f < 5 ? 0 : Math.min(24 * 60, 15 * 2 ** (f - 5)) * MIN;
async function checkPin(id, pin) {
  const p = A.acctPath(id), r = await A.read(p);
  if (!r || r.v.kind !== 'name') return { code: 404, error: 'noname' };
  const now = Date.now(), a = r.v;
  if ((a.until || 0) > now) return { code: 429, error: 'locked', wait: a.until - now };
  const f = (a.f || 0) + 1, until = lockFor(f) ? now + lockFor(f) : 0;
  const etag = await A.write(p, { ...a, f, until }, r.etag);
  if (!etag) return { code: 429, error: 'busy' };
  if (!same(await hash(pin, a.salt), a.hash)) return until ? { code: 429, error: 'locked', wait: until - now } : { code: 401, error: 'pin', left: 5 - f };
  return { a: { ...a, f: 0, until: 0 }, etag, path: p };
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const out = (c, v) => res.status(c).json(v);
  try {
    if (req.method === 'GET') {
      const s = await A.session(req);
      if (!s) return out(401, { error: 'login' });
      const r = await A.read(A.recPath(s.id)), rev = r ? r.v.rev : 0;
      const o = { ...me(s.a), rev, at: r ? r.v.at : 0 };
      if (r && String(rev) !== String((req.query || {}).rev)) o.data = r.v.data;
      return out(200, o);
    }
    if (req.method !== 'POST') return out(405, { error: 'method' });
    if (req.headers['x-qsb'] !== '1') return out(403, { error: 'origin' });
    let b = req.body || {};
    if (typeof b === 'string') b = JSON.parse(b || '{}');
    const op = String(b.op || '');

    if (op === 'logout') { res.setHeader('Set-Cookie', A.clearCookie); return out(200, { ok: true }); }

    if (op === 'signup' || op === 'login') {
      if (tooMany(req, op, op === 'signup' ? 20 : 40, 60 * MIN)) return out(429, { error: 'many' });
      const name = A.nameOf(b.name), pin = String(b.pin || '');
      if (!A.okName(name)) return out(400, { error: 'name' });
      if (!/^[\x21-\x7e]{6,40}$/.test(pin)) return out(400, { error: 'short' });
      const id = A.idOfName(name);
      if (op === 'signup') {
        if (weak(pin)) return out(400, { error: 'weak' });
        const salt = A.rnd(16), a = { kind: 'name', name, k: A.rnd(8), sv: 1, salt, hash: await hash(pin, salt), f: 0, until: 0, at: Date.now() };
        if (!(await A.write(A.acctPath(id), a))) return out(409, { error: 'taken' });
        res.setHeader('Set-Cookie', A.cookieFor(id, a));
        return out(200, me(a));
      }
      const c = await checkPin(id, pin);
      if (!c.a) { const { code, ...e } = c; return out(code, e); }
      await A.write(c.path, c.a, c.etag);
      res.setHeader('Set-Cookie', A.cookieFor(id, c.a));
      return out(200, me(c.a));
    }

    const s = await A.session(req);
    if (!s) return out(401, { error: 'login' });

    if (op === 'save') {
      const data = String(b.data || '');
      if (data.length > 2000000) return out(413, { error: 'large' });
      if (!/^QSB[01]:[A-Za-z0-9+/]+=*$/.test(data)) return out(400, { error: 'data' });
      const p = A.recPath(s.id), r = await A.read(p), v = r ? r.v : { rev: 0, at: 0, m: '', c: 0 };
      if (v.rev !== Number(b.rev)) return out(409, { error: 'rev' });
      // 無料枠（書き込み月2,000回）を1人で使い切らないように止める
      const now = Date.now(), m = new Date(now).toISOString().slice(0, 7), c = v.m === m ? v.c : 0;
      if (now - v.at < MIN) return out(429, { error: 'soon' });
      if (c >= 60) return out(429, { error: 'month' });
      const n = { rev: v.rev + 1, at: now, m, c: c + 1, data };
      if (!(await A.write(p, n, r && r.etag))) return out(409, { error: 'rev' });
      return out(200, { rev: n.rev, at: now });
    }
    if (op === 'pin') {
      if (s.a.kind !== 'name') return out(400, { error: 'kind' });
      const pin = String(b.pin || '');
      if (!/^[\x21-\x7e]{6,40}$/.test(pin)) return out(400, { error: 'short' });
      if (weak(pin)) return out(400, { error: 'weak' });
      // ログイン中なら、忘れたときも新しい番号にできる。ほかの端末は入り直しになる
      const salt = A.rnd(16), a = { ...s.a, salt, hash: await hash(pin, salt), sv: s.a.sv + 1, f: 0, until: 0 };
      if (!(await A.write(A.acctPath(s.id), a, s.etag))) return out(429, { error: 'busy' });
      res.setHeader('Set-Cookie', A.cookieFor(s.id, a));
      return out(200, me(a));
    }
    if (op === 'delete') {
      await del([A.recPath(s.id), A.acctPath(s.id)]);
      res.setHeader('Set-Cookie', A.clearCookie);
      return out(200, { ok: true });
    }
    return out(400, { error: 'op' });
  } catch (e) {
    return out(500, { error: 'server' });
  }
};
