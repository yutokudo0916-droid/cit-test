// 記録の保存（ユーザー登録）で共通に使う部分。ファイル名が _ で始まるので、URLとしては開けない
const crypto = require('crypto');
const { put, get, BlobPreconditionFailedError } = require('@vercel/blob');
const DAY = 86400000, KEEP = 180 * DAY;

const sha = v => crypto.createHash('sha256').update(v).digest('hex').slice(0, 40);
const rnd = n => crypto.randomBytes(n).toString('hex');
// 表示用の名前と、同じ名前かを比べる形（全角半角・大文字小文字の違いは同じとみなす）
const nameOf = v => String(v == null ? '' : v).normalize('NFKC').trim();
const okName = n => /^[\p{L}\p{N}\p{M}ー_\-.]{2,20}$/u.test(n);
const idOfName = n => 'n_' + sha('name:' + n.toLowerCase());
const idOfGoogle = sub => 'g_' + sha('google:' + sub);

// 署名のかぎは、もともとある秘密の値から作る（外には出ない）
function key() {
  const s = process.env.SESSION_SECRET || process.env.BLOB_READ_WRITE_TOKEN || process.env.CRON_SECRET;
  if (!s) throw new Error('no secret');
  return crypto.createHmac('sha256', s).update('qsb-user-session-v1').digest();
}
const mac = p => crypto.createHmac('sha256', key()).update(p).digest('base64url');
function cookieFor(id, a) {
  const p = Buffer.from(JSON.stringify({ id, k: a.k, sv: a.sv, exp: Date.now() + KEEP })).toString('base64url');
  return 'usr=' + p + '.' + mac(p) + '; Path=/api; Max-Age=' + KEEP / 1000 + '; HttpOnly; Secure; SameSite=Lax';
}
const clearCookie = 'usr=; Path=/api; Max-Age=0; HttpOnly; Secure; SameSite=Lax';
function readCookie(req) {
  const c = (req.headers.cookie || '').split(/;\s*/).find(x => x.startsWith('usr='));
  if (!c) return null;
  const [p, m] = c.slice(4).split('.');
  if (!p || !m) return null;
  const a = Buffer.from(m), b = Buffer.from(mac(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const v = JSON.parse(Buffer.from(p, 'base64url').toString()); return v.exp > Date.now() && /^[ng]_[0-9a-f]{40}$/.test(v.id) ? v : null; } catch (e) { return null; }
}

// 読むときは必ず最新を読む。etag は「読んだ後に誰も書いていないときだけ書く」ために使う
async function read(path) {
  const g = await get(path, { access: 'private', useCache: false });
  if (!g || g.statusCode !== 200) return null;
  return { v: JSON.parse(await new Response(g.stream).text()), etag: g.blob.etag };
}
// etag なし＝新しく作る（同じものがあれば失敗）。書けたら新しい etag、先を越されたら null
async function write(path, v, etag) {
  const o = { access: 'private', contentType: 'application/json', addRandomSuffix: false };
  if (etag) o.ifMatch = etag;
  try { return (await put(path, JSON.stringify(v), o)).etag; }
  catch (e) {
    if (e instanceof BlobPreconditionFailedError) return null;
    if (!etag && /already exists/i.test(String(e && e.message))) return null;
    throw e;
  }
}
const acctPath = id => 'acct/' + id + '.json', recPath = id => 'rec/' + id + '.json';

async function session(req) {
  const s = readCookie(req);
  if (!s) return null;
  const a = await read(acctPath(s.id));
  return a && a.v.k === s.k && a.v.sv === s.sv ? { id: s.id, a: a.v, etag: a.etag } : null;
}
// Googleで入った人。最初の1回だけ登録を作る。メールアドレスと名前は保存しない
async function googleAcct(sub) {
  const id = idOfGoogle(sub), p = acctPath(id);
  let a = await read(p);
  if (!a) {
    const v = { kind: 'google', name: '', k: rnd(8), sv: 1, at: Date.now() };
    if (await write(p, v)) return { id, a: v };
    a = await read(p);
  }
  return { id, a: a.v };
}
module.exports = { sha, rnd, nameOf, okName, idOfName, cookieFor, clearCookie, session, read, write, acctPath, recPath, googleAcct };
