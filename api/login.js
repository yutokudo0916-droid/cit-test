const CLIENT_ID = '359217256318-vst09htah5tc6i1mmpo7j5rppc6nnouv.apps.googleusercontent.com';
const ADMIN = 'yutokudo0916@gmail.com';
const A = require('./_acct');

module.exports = async (req, res) => {
  let user = false; // 記録の保存のログイン（画面のボタンが state=user を付ける）。それ以外は管理者ページ
  const back = (q) => { res.statusCode = 303; res.setHeader('Location', '/' + (user ? (q || '').replace('login=', 'acct=') : (q || '')) + (user ? '#acct' : '#admin')); res.end(); };
  try {
    if (req.method !== 'POST') return back();
    let b = req.body || {};
    if (typeof b === 'string') b = Object.fromEntries(new URLSearchParams(b));
    user = b.state === 'user';
    const ck = (req.headers.cookie || '').split(/;\s*/).find(x => x.startsWith('g_csrf_token='));
    if (!ck || !b.g_csrf_token || ck.slice(13) !== b.g_csrf_token) return back('?login=csrf');
    const t = String(b.credential || '');
    const r = await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(t));
    if (!r.ok) return back('?login=bad');
    const j = await r.json();
    const valid = j.aud === CLIENT_ID &&
      (j.iss === 'accounts.google.com' || j.iss === 'https://accounts.google.com') && Number(j.exp) * 1000 > Date.now();
    if (user) {
      if (!valid || !j.sub) return back('?login=bad');
      const g = await A.googleAcct(String(j.sub));
      res.setHeader('Set-Cookie', A.cookieFor(g.id, g.a));
      return back('?login=ok');
    }
    const ok = valid && j.email === ADMIN && String(j.email_verified) === 'true';
    if (!ok) return back('?login=notadmin');
    const age = Math.max(60, Math.min(3300, Math.floor(Number(j.exp) - Date.now() / 1000) - 60));
    res.setHeader('Set-Cookie', 'adm=' + encodeURIComponent(t) + '; Path=/api; Max-Age=' + age + '; HttpOnly; Secure; SameSite=Lax');
    return back();
  } catch (e) { return back('?login=error'); }
};
