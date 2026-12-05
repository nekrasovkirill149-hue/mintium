// Сервер: принимает логи из мини-аппа и отдаёт их админке.
// Нужны: D1-база с привязкой DB и секрет BOT_TOKEN.
// Логи и админка доступны только этому аккаунту:
const OWNER = 'minti44';
const enc = new TextEncoder();
const json = (data, status = 200) => new Response(JSON.stringify(data), {status, headers:{'content-type':'application/json', 'cache-control':'no-store'}});

async function hmac(key, msg){
  const k = await crypto.subtle.importKey('raw', key, {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}

// проверка подписи Telegram: без неё любой мог бы писать логи от чужого имени
async function tgUser(initData, token){
  const p = new URLSearchParams(String(initData || ''));
  const hash = p.get('hash'); p.delete('hash');
  const check = [...p].map(([k,v]) => `${k}=${v}`).sort().join('\n');
  const sign = await hmac(await hmac(enc.encode('WebAppData'), token), check);
  const hex = [...sign].map(b => b.toString(16).padStart(2,'0')).join('');
  if (hex !== hash || Date.now()/1000 - Number(p.get('auth_date')) > 172800) return null;
  try { return JSON.parse(p.get('user')); } catch { return null; }
}

// id владельца запоминается при первом входе: юзернейм можно сменить, id нет
async function ownerId(db){
  return (await db.prepare("SELECT v FROM settings WHERE k='owner'").first())?.v || null;
}
async function isOwner(db, u){
  let id = await ownerId(db);
  if (!id && u.username?.toLowerCase() === OWNER) {
    await db.prepare("INSERT OR IGNORE INTO settings (k,v) VALUES ('owner',?)").bind(String(u.id)).run();
    id = await ownerId(db);
  }
  return id === String(u.id);
}

async function init(db){
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)'),
    db.prepare('CREATE TABLE IF NOT EXISTS players (id TEXT PRIMARY KEY, name TEXT, coins INTEGER, items TEXT, seen INTEGER, grant_coins INTEGER NOT NULL DEFAULT 0)'),
    db.prepare('CREATE TABLE IF NOT EXISTS logs (n INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, player TEXT, type TEXT, text TEXT)')
  ]);
}

export default {
  async fetch(req, env, ctx){
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    if (!env.DB || !env.BOT_TOKEN) return json({error:'Не настроены DB или BOT_TOKEN'}, 500);
    const db = env.DB;
    await init(db);
    const body = req.method === 'POST' ? await req.json().catch(() => ({})) : {};

    if (url.pathname === '/api/sync' && req.method === 'POST') {
      const u = await tgUser(body.initData, env.BOT_TOKEN);
      if (!u) return json({error:'auth'}, 401);
      const id = String(u.id), now = Date.now();
      const name = [u.first_name, u.last_name].filter(Boolean).join(' ') + (u.username ? ` (@${u.username})` : '');
      await db.prepare('INSERT INTO players (id,name,coins,items,seen) VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, coins=excluded.coins, items=excluded.items, seen=excluded.seen')
        .bind(id, name, Math.round(Number(body.coins) || 0), JSON.stringify((body.items || []).slice(0,300)).slice(0,20000), now).run();
      const events = (Array.isArray(body.events) ? body.events : []).slice(0,50);
      if (events.length) await db.batch(events.map(e => db.prepare('INSERT INTO logs (ts,player,type,text) VALUES (?,?,?,?)')
        .bind(Math.min(Number(e.ts) || now, now), id, String(e.type).slice(0,20), String(e.text).slice(0,600))));
      const owner = await isOwner(db, u);
      const to = await ownerId(db);
      if (!owner && to && events.length) {
        const text = `${name}\n` + events.map(e => `• ${String(e.type)}: ${String(e.text)}`).join('\n');
        ctx.waitUntil(fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendMessage`, {
          method:'POST', headers:{'content-type':'application/json'},
          body:JSON.stringify({chat_id:to, text:text.slice(0,4000)})
        }).catch(() => {}));
      }
      let grant = 0;
      if (body.canGrant) {
        const row = await db.prepare('SELECT grant_coins AS g FROM players WHERE id=?').bind(id).first();
        grant = row?.g || 0;
        if (grant) await db.prepare('UPDATE players SET grant_coins = grant_coins - ? WHERE id=?').bind(grant, id).run();
      }
      return json({grant, owner});
    }

    // ---- админка ----
    const admin = await tgUser((req.headers.get('authorization') || '').replace(/^tma /, ''), env.BOT_TOKEN);
    if (!admin || !(await isOwner(db, admin))) return json({error:'Нет доступа'}, 403);

    if (url.pathname === '/api/admin' && req.method === 'GET') {
      const who = url.searchParams.get('player');
      const players = (await db.prepare('SELECT * FROM players ORDER BY seen DESC').all()).results;
      const q = 'SELECT l.n, l.ts, l.player, l.type, l.text, p.name FROM logs l LEFT JOIN players p ON p.id=l.player';
      const logs = (await (who ? db.prepare(q + ' WHERE l.player=? ORDER BY l.n DESC LIMIT 300').bind(who) : db.prepare(q + ' ORDER BY l.n DESC LIMIT 300')).all()).results;
      return json({players, logs});
    }
    if (url.pathname === '/api/admin/grant' && req.method === 'POST') {
      const amount = Math.round(Number(body.amount));
      if (!amount || Math.abs(amount) > 1e9) return json({error:'Неверная сумма'}, 400);
      await db.prepare('UPDATE players SET grant_coins = grant_coins + ? WHERE id=?').bind(amount, String(body.player)).run();
      return json({ok:true});
    }
    return json({error:'not found'}, 404);
  }
};
