// 通信制高校一覧 口コミAPI（Cloudflare Workers + D1）
// 必要な設定：D1 バインディング「DB」、シークレット「ADMIN_TOKEN」「SALT」
// 任意：シークレット「TURNSTILE_SECRET」（ロボット判定を使う場合）

const ROLES = ['在校生', '卒業生', '保護者', '元在校生（転校・退学）', 'その他'];
const MAX_BODY = 1000, MIN_BODY = 20;
const SCHEMA = `CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  school TEXT NOT NULL,
  school_name TEXT,
  role TEXT,
  rating INTEGER,
  body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  reports INTEGER NOT NULL DEFAULT 0,
  ip_hash TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_reviews_school ON reviews (school, status);
CREATE TABLE IF NOT EXISTS hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL DEFAULT (datetime('now')),
  path TEXT, ref TEXT, ip TEXT, country TEXT, region TEXT, city TEXT, asorg TEXT, ua TEXT
);
CREATE INDEX IF NOT EXISTS idx_hits_ts ON hits (ts);
CREATE TABLE IF NOT EXISTS contacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL DEFAULT (datetime('now')),
  kind TEXT, name TEXT, email TEXT, page TEXT, body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new', ip_hash TEXT
);`;
const KEEP_DAYS = 90;

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
const html = (s, status = 200) => new Response(s, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'X-Robots-Tag': 'noindex' } });

async function sha256(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}
let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  for (const q of SCHEMA.split(';').map(x => x.trim()).filter(Boolean)) await env.DB.prepare(q).run();
  schemaReady = true;
}
function isAdmin(req, env) {
  const h = req.headers.get('Authorization') || '';
  return env.ADMIN_TOKEN && h === 'Bearer ' + env.ADMIN_TOKEN;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (!env.DB) return json({ error: 'D1 のバインディング「DB」が設定されていません' }, 500);
    await ensureSchema(env);
    const p = url.pathname.replace(/\/+$/, '') || '/';

    // お問い合わせ
    if (p === '/contact' && req.method === 'POST') {
      let d; try { d = await req.json(); } catch { return json({ error: '送信内容を読み取れませんでした' }, 400); }
      if (d.website) return json({ ok: true });
      const KINDS = ['データの誤り', '掲載内容について', '口コミについて', 'サイトの不具合', 'その他'];
      const kind = KINDS.includes(d.kind) ? d.kind : 'その他';
      const body = String(d.body || '').replace(/\r\n/g, '\n').trim();
      const email = String(d.email || '').trim().slice(0, 200);
      if (body.length < 5) return json({ error: '内容を5文字以上で書いてください' }, 400);
      if (body.length > 3000) return json({ error: '内容は3000文字以内で書いてください' }, 400);
      if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: 'メールアドレスの形式が正しくありません' }, 400);
      const ipHash = await sha256((env.SALT || '') + (req.headers.get('CF-Connecting-IP') || ''));
      const { results } = await env.DB.prepare("SELECT COUNT(*) AS n FROM contacts WHERE ip_hash = ? AND ts > datetime('now', '-1 day')").bind(ipHash).all();
      if (results[0].n >= 5) return json({ error: '1日に送信できる数の上限に達しました' }, 429);
      await env.DB.prepare('INSERT INTO contacts (kind, name, email, page, body, ip_hash) VALUES (?, ?, ?, ?, ?, ?)')
        .bind(kind, String(d.name || '').slice(0, 100), email, String(d.page || '').slice(0, 300), body, ipHash).run();
      return json({ ok: true });
    }
    if (p === '/admin/contacts' && req.method === 'GET') {
      if (!isAdmin(req, env)) return json({ error: 'unauthorized' }, 401);
      const { results } = await env.DB.prepare('SELECT id, ts, kind, name, email, page, body, status FROM contacts ORDER BY id DESC LIMIT 300').all();
      return json({ contacts: results });
    }
    if (p === '/admin/contact-set' && req.method === 'POST') {
      if (!isAdmin(req, env)) return json({ error: 'unauthorized' }, 401);
      const d = await req.json();
      if (d.status === 'delete') await env.DB.prepare('DELETE FROM contacts WHERE id = ?').bind(Number(d.id)).run();
      else if (['new', 'done'].includes(d.status)) await env.DB.prepare('UPDATE contacts SET status = ? WHERE id = ?').bind(d.status, Number(d.id)).run();
      return json({ ok: true });
    }
    // アクセス記録
    if (p === '/hit' && req.method === 'POST') {
      let d = {}; try { d = await req.json(); } catch {}
      const cf = req.cf || {};
      await env.DB.prepare('INSERT INTO hits (path, ref, ip, country, region, city, asorg, ua) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        .bind(String(d.path || '').slice(0, 300), String(d.ref || '').slice(0, 300), req.headers.get('CF-Connecting-IP') || '',
          cf.country || '', cf.region || '', cf.city || '', cf.asOrganization || '', (req.headers.get('User-Agent') || '').slice(0, 300)).run();
      if (Math.random() < 0.02) await env.DB.prepare(`DELETE FROM hits WHERE ts < datetime('now', '-${KEEP_DAYS} day')`).run();
      return new Response(null, { status: 204, headers: cors });
    }
    if (p === '/admin/hits' && req.method === 'GET') {
      if (!isAdmin(req, env)) return json({ error: 'unauthorized' }, 401);
      const days = Math.min(90, Math.max(1, Number(url.searchParams.get('days')) || 7));
      const { results } = await env.DB.prepare(`SELECT ts, path, ref, ip, country, region, city, asorg, ua FROM hits WHERE ts > datetime('now', '-' || ? || ' day') ORDER BY id DESC LIMIT 5000`).bind(days).all();
      if (url.searchParams.get('format') === 'csv') {
        const q = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
        const csv = '\ufeff日時(UTC),ページ,参照元,IPアドレス,国,地域,市区町村,回線・組織,ブラウザ\n' + results.map(r => [r.ts, r.path, r.ref, r.ip, r.country, r.region, r.city, r.asorg, r.ua].map(q).join(',')).join('\n');
        return new Response(csv, { headers: { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="access.csv"', ...cors } });
      }
      const top = (await env.DB.prepare(`SELECT path, COUNT(*) AS n FROM hits WHERE ts > datetime('now', '-' || ? || ' day') GROUP BY path ORDER BY n DESC LIMIT 30`).bind(days).all()).results;
      return json({ hits: results.slice(0, 300), total: results.length, top });
    }
    // 公開された口コミ（学校ごと）
    if (p === '/reviews' && req.method === 'GET') {
      const school = (url.searchParams.get('school') || '').slice(0, 40);
      if (!school) return json({ error: 'school が必要です' }, 400);
      const { results } = await env.DB.prepare(
        "SELECT id, role, rating, body, created_at FROM reviews WHERE school = ? AND status = 'approved' ORDER BY id DESC LIMIT 100").bind(school).all();
      return json({ reviews: results });
    }
    // 投稿（承認待ちとして保存）
    if (p === '/reviews' && req.method === 'POST') {
      let d; try { d = await req.json(); } catch { return json({ error: '送信内容を読み取れませんでした' }, 400); }
      if (d.website) return json({ ok: true }); // ロボット対策のおとり欄
      const school = String(d.school || '').slice(0, 40), schoolName = String(d.school_name || '').slice(0, 80);
      const role = ROLES.includes(d.role) ? d.role : 'その他';
      const rating = Math.round(Number(d.rating));
      const body = String(d.body || '').replace(/\r\n/g, '\n').trim();
      if (!/^[0-9a-f]{8}$/.test(school)) return json({ error: '学校が正しくありません' }, 400);
      if (!(rating >= 1 && rating <= 5)) return json({ error: '評価を1〜5で選んでください' }, 400);
      if (body.length < MIN_BODY) return json({ error: `本文は${MIN_BODY}文字以上で書いてください` }, 400);
      if (body.length > MAX_BODY) return json({ error: `本文は${MAX_BODY}文字以内で書いてください` }, 400);
      if (/https?:\/\//i.test(body)) return json({ error: 'URLは書き込めません' }, 400);
      if (env.TURNSTILE_SECRET) {
        const fd = new FormData(); fd.append('secret', env.TURNSTILE_SECRET); fd.append('response', String(d.token || ''));
        const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: fd });
        if (!(await r.json()).success) return json({ error: 'ロボットではないことの確認に失敗しました' }, 400);
      }
      await env.DB.prepare("UPDATE reviews SET ip_hash = NULL WHERE ip_hash IS NOT NULL AND created_at < datetime('now', '-2 day')").run();
      const ip = req.headers.get('CF-Connecting-IP') || '';
      const ipHash = await sha256((env.SALT || '') + ip);
      const { results } = await env.DB.prepare(
        "SELECT COUNT(*) AS n FROM reviews WHERE ip_hash = ? AND created_at > datetime('now', '-1 day')").bind(ipHash).all();
      if (results[0].n >= 5) return json({ error: '1日に投稿できる数の上限に達しました' }, 429);
      await env.DB.prepare('INSERT INTO reviews (school, school_name, role, rating, body, ip_hash) VALUES (?, ?, ?, ?, ?, ?)')
        .bind(school, schoolName, role, rating, body, ipHash).run();
      return json({ ok: true });
    }
    // 不適切な口コミの報告
    if (p === '/report' && req.method === 'POST') {
      let d; try { d = await req.json(); } catch { return json({ error: 'bad request' }, 400); }
      await env.DB.prepare('UPDATE reviews SET reports = reports + 1 WHERE id = ?').bind(Number(d.id) || 0).run();
      return json({ ok: true });
    }
    // 管理用API
    if (p === '/admin/list' && req.method === 'GET') {
      if (!isAdmin(req, env)) return json({ error: 'unauthorized' }, 401);
      const st = ['pending', 'approved', 'rejected'].includes(url.searchParams.get('status')) ? url.searchParams.get('status') : 'pending';
      const { results } = await env.DB.prepare(
        'SELECT id, school, school_name, role, rating, body, status, reports, created_at FROM reviews WHERE status = ? OR (? = \'approved\' AND reports > 0 AND status = \'approved\') ORDER BY reports DESC, id DESC LIMIT 200').bind(st, st).all();
      return json({ reviews: results });
    }
    if (p === '/admin/set' && req.method === 'POST') {
      if (!isAdmin(req, env)) return json({ error: 'unauthorized' }, 401);
      const d = await req.json();
      if (d.status === 'delete') await env.DB.prepare('DELETE FROM reviews WHERE id = ?').bind(Number(d.id)).run();
      else if (['approved', 'rejected', 'pending'].includes(d.status))
        await env.DB.prepare('UPDATE reviews SET status = ?, reports = CASE WHEN ? = \'approved\' THEN 0 ELSE reports END WHERE id = ?').bind(d.status, d.status, Number(d.id)).run();
      return json({ ok: true });
    }
    // 管理ページ
    if (p === '/admin') return html(ADMIN_HTML);
    if (p === '/') return json({ ok: true, service: 'kuchikomi' });
    return json({ error: 'not found' }, 404);
  },
};

const ADMIN_HTML = `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>サイト管理</title>
<style>body{font-family:Arial,"Hiragino Kaku Gothic ProN",sans-serif;font-size:14px;margin:0;color:#333}header{background:#f60;color:#fff;padding:8px;font-weight:700}main{padding:8px}
.r{border-bottom:1px solid #ddd;padding:8px 0}.m{font-size:12px;color:#666}.b{white-space:pre-wrap;margin:4px 0}button{font:inherit;padding:6px 10px;margin:0 4px 4px 0;border:1px solid #999;background:#f4f4f4}
button.ok{background:#2a8a2a;color:#fff;border-color:#2a8a2a}button.ng{background:#c00;color:#fff;border-color:#c00}.tabs button[aria-pressed=true]{background:#f60;color:#fff;border-color:#f60}input{font:inherit;padding:6px;width:100%;box-sizing:border-box}.rep{color:#c00;font-weight:700}</style></head>
<body><header>サイト管理（口コミ・アクセス記録・問い合わせ）</header><main>
<div id="login"><p>管理用パスワード（ADMIN_TOKEN）を入れてください。</p><input id="tk" type="password"><p><button class="ok" id="go">開く</button></p></div>
<div id="app" hidden><div class="tabs"><button data-s="pending" aria-pressed="true">承認待ち</button><button data-s="approved">公開中</button><button data-s="rejected">非公開</button><button data-s="hits">アクセス記録</button><button data-s="contacts">問い合わせ</button></div><div id="list"></div></div>
</main><script>
let T=sessionStorage.getItem('kt')||'',S='pending';const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function api(path,opt={}){const r=await fetch(path,{...opt,headers:{'Content-Type':'application/json',Authorization:'Bearer '+T}});if(r.status===401){$('login').hidden=false;$('app').hidden=true;throw new Error('401')}return r.json()}
async function load(){if(S==='hits')return loadHits();if(S==='contacts')return loadContacts();const d=await api('/admin/list?status='+S);$('login').hidden=true;$('app').hidden=false;
document.querySelectorAll('.tabs button').forEach(b=>b.setAttribute('aria-pressed',b.dataset.s===S));
$('list').innerHTML=d.reviews.length?d.reviews.map(r=>'<div class="r"><div class="m">#'+r.id+'　'+esc(r.school_name||r.school)+'　'+esc(r.role)+'　評価'+r.rating+'　'+esc(r.created_at)+(r.reports?'　<span class="rep">報告'+r.reports+'件</span>':'')+'</div><div class="b">'+esc(r.body)+'</div>'+
(S!=='approved'?'<button class="ok" data-id="'+r.id+'" data-st="approved">公開する</button>':'')+(S!=='rejected'?'<button data-id="'+r.id+'" data-st="rejected">非公開にする</button>':'')+'<button class="ng" data-id="'+r.id+'" data-st="delete">削除</button></div>').join(''):'<p>ありません</p>'}
async function loadContacts(){const d=await api('/admin/contacts');$('login').hidden=true;$('app').hidden=false;
document.querySelectorAll('.tabs button').forEach(b=>b.setAttribute('aria-pressed',b.dataset.s===S));
$('list').innerHTML=d.contacts.length?d.contacts.map(c=>'<div class="r"'+(c.status==='done'?' style="opacity:.55"':'')+'><div class="m">#'+c.id+'　'+esc(c.ts)+'　<b>'+esc(c.kind)+'</b>'+(c.status==='done'?'　対応済み':'　<span class="rep">未対応</span>')+'</div><div class="m">'+esc(c.name||'名前なし')+'　'+esc(c.email||'返信先なし')+(c.page?'　ページ：'+esc(c.page):'')+'</div><div class="b">'+esc(c.body)+'</div>'+
(c.status==='done'?'<button data-cid="'+c.id+'" data-cst="new">未対応に戻す</button>':'<button class="ok" data-cid="'+c.id+'" data-cst="done">対応済みにする</button>')+'<button class="ng" data-cid="'+c.id+'" data-cst="delete">削除</button></div>').join(''):'<p>ありません</p>'}
async function loadHits(){const d=await api('/admin/hits?days=7');$('login').hidden=true;$('app').hidden=false;
document.querySelectorAll('.tabs button').forEach(b=>b.setAttribute('aria-pressed',b.dataset.s===S));
$('list').innerHTML='<p>直近7日：'+d.total+'件　<button id="csv">CSVで保存（7日分）</button></p><h3>よく見られたページ</h3>'+d.top.map(x=>'<div class="m">'+x.n+'　'+esc(x.path)+'</div>').join('')+'<h3>最近のアクセス</h3>'+d.hits.map(h=>'<div class="r"><div class="m">'+esc(h.ts)+'　'+esc(h.ip)+'　'+esc([h.country,h.region,h.city].filter(Boolean).join(' '))+'　'+esc(h.asorg)+'</div><div>'+esc(h.path)+'</div><div class="m">参照元：'+esc(h.ref||'なし')+'</div></div>').join('');
$('csv').onclick=async()=>{const r=await fetch('/admin/hits?days=7&format=csv',{headers:{Authorization:'Bearer '+T}});const b=await r.blob();const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='access.csv';a.click()}}
$('go').onclick=()=>{T=$('tk').value.trim();sessionStorage.setItem('kt',T);load().catch(()=>{})};
document.querySelector('.tabs').onclick=e=>{const b=e.target.closest('button');if(b){S=b.dataset.s;load()}};
$('list').onclick=async e=>{const cb=e.target.closest('button[data-cid]');if(cb){if(cb.dataset.cst==='delete'&&!window.confirm('削除しますか？'))return;await api('/admin/contact-set',{method:'POST',body:JSON.stringify({id:cb.dataset.cid,status:cb.dataset.cst})});return load()}const b=e.target.closest('button[data-id]');if(!b)return;if(b.dataset.st==='delete'&&!window.confirm('削除しますか？'))return;await api('/admin/set',{method:'POST',body:JSON.stringify({id:b.dataset.id,status:b.dataset.st})});load()};
if(T)load().catch(()=>{});
</script></body></html>`;
