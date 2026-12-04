/* Kho dữ liệu chung cho web Quản lý đào tạo (chạy trên Cloudflare Workers + D1).
   - Mỗi bản ghi là 1 dòng trong bảng docs: k = "<nhóm>/<mã>", v = JSON.
   - ver tăng dần sau mỗi lần ghi: trình duyệt hỏi "có gì mới sau ver X" để đồng bộ.
   - Mọi yêu cầu phải kèm mật khẩu chung (header X-App-Pass) = biến bí mật APP_PASSWORD.
   Bindings cần có: D1 database tên biến DB; secret APP_PASSWORD; (tuỳ chọn) ALLOWED_ORIGINS. */

// k = "<nhóm>/<mã>": nhóm là chữ thường (courses, roster, cabin…), nhận mọi nhóm để thêm chức năng mới không phải sửa Worker
const KEY_RE = /^([a-z]{2,24})\/([A-Za-z0-9_.\-]{1,120})$/;
const MAX_DOC = 900 * 1024;      // 1 bản ghi tối đa ~900 KB
const MAX_OPS = 400;             // số bản ghi tối đa trong 1 lần lưu

let ready = false;
async function ensure(db) {
  if (ready) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS docs (k TEXT PRIMARY KEY, v TEXT, ver INTEGER NOT NULL, del INTEGER NOT NULL DEFAULT 0)'),
    db.prepare('CREATE INDEX IF NOT EXISTS docs_ver ON docs(ver)'),
  ]);
  ready = true;
}

async function sha(s) { return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))); }
async function samePass(a, b) {
  const [x, y] = await Promise.all([sha(a), sha(b)]);
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const origin = req.headers.get('Origin') || '';
    const allow = (env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim()).filter(Boolean);
    const ao = allow.includes('*') ? '*' : (allow.includes(origin) ? origin : allow[0] || 'null');
    const cors = {
      'Access-Control-Allow-Origin': ao,
      'Access-Control-Allow-Headers': 'Content-Type, X-App-Pass',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin',
    };
    const json = (o, s = 200) => new Response(JSON.stringify(o), {
      status: s, headers: { ...cors, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (url.pathname === '/api/ping') return json({ ok: true, configured: !!(env.APP_PASSWORD && env.DB) });
    if (!env.DB || !env.APP_PASSWORD) return json({ error: 'not_configured' }, 500);

    const pass = req.headers.get('X-App-Pass') || '';
    if (!pass || !(await samePass(pass, env.APP_PASSWORD))) {
      await new Promise(r => setTimeout(r, 600));
      return json({ error: 'unauthorized' }, 401);
    }
    await ensure(env.DB);

    try {
      if (url.pathname === '/api/sync' && req.method === 'GET') {
        const since = Math.max(0, parseInt(url.searchParams.get('since') || '0', 10) || 0);
        const { results } = await env.DB.prepare('SELECT k, v, ver, del FROM docs WHERE ver > ? ORDER BY ver').bind(since).all();
        let ver = since;
        const docs = results.map(r => { if (r.ver > ver) ver = r.ver; return r.del ? { k: r.k, d: 1 } : { k: r.k, v: JSON.parse(r.v) }; });
        if (since === 0) {
          // lần tải đầu: không cần gửi các bản ghi đã xoá
          const live = docs.filter(x => !x.d);
          return json({ ver, docs: live });
        }
        return json({ ver, docs });
      }

      if (url.pathname === '/api/write' && req.method === 'POST') {
        const body = await req.json();
        const ops = Array.isArray(body && body.ops) ? body.ops : null;
        if (!ops || !ops.length) return json({ error: 'empty' }, 400);
        if (ops.length > MAX_OPS) return json({ error: 'too_many' }, 413);
        const stmts = [];
        for (const op of ops) {
          const m = typeof op.k === 'string' && op.k.match(KEY_RE);
          if (!m) return json({ error: 'bad_key', k: op.k }, 400);
          if (op.v === null || op.v === undefined) {
            stmts.push(env.DB.prepare('UPDATE docs SET v = NULL, del = 1, ver = (SELECT COALESCE(MAX(ver), 0) + 1 FROM docs) WHERE k = ? AND del = 0').bind(op.k));
          } else {
            const s = JSON.stringify(op.v);
            if (s.length > MAX_DOC) return json({ error: 'too_large', k: op.k }, 413);
            stmts.push(env.DB.prepare(
              'INSERT INTO docs (k, v, ver, del) VALUES (?1, ?2, (SELECT COALESCE(MAX(ver), 0) + 1 FROM docs), 0) ' +
              'ON CONFLICT(k) DO UPDATE SET v = excluded.v, ver = excluded.ver, del = 0 WHERE docs.v IS NOT excluded.v'
            ).bind(op.k, s));
          }
        }
        await env.DB.batch(stmts);
        return json({ ok: true });
      }
      return json({ error: 'not_found' }, 404);
    } catch (e) {
      return json({ error: 'server', message: String(e && e.message || e).slice(0, 300) }, 500);
    }
  },
};
