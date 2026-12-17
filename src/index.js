const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, Range',
};

const MAX_UPLOAD_BYTES = 30 * 1024 * 1024; // Giới hạn 30MB / file
const loginAttempts = new Map();

const MIME_MAP = {
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  gif: 'image/gif',
  svg: 'image/svg+xml',
  avif: 'image/avif',
  mp3: 'audio/mpeg',
  m4a: 'audio/mp4',
  mp4: 'audio/mp4',
  aac: 'audio/aac',
  wav: 'audio/wav',
  ogg: 'audio/ogg',
  webm: 'audio/webm',
};

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

function inferContentType(ext, rawType) {
  if (rawType && rawType !== 'application/octet-stream') return rawType;
  return MIME_MAP[ext] || 'application/octet-stream';
}

function getSupabaseConfig(env) {
  const rawUrl = String(env.SUPABASE_URL || '').trim();
  const baseUrl = rawUrl.replace(/\/+$/, '').replace(/\/(storage|rest)\/v1.*$/, '');
  const secretKey = String(env.SUPABASE_SECRET_KEY || '').trim();
  const bucket = String(env.SUPABASE_BUCKET || 'museum-media').trim() || 'museum-media';
  return { baseUrl, secretKey, bucket };
}

function buildSupabaseHeaders(secretKey, extra = {}) {
  const headers = {
    'apikey': secretKey,
    ...extra,
  };
  if (secretKey && secretKey.startsWith('eyJ')) {
    headers['Authorization'] = `Bearer ${secretKey}`;
  }
  return headers;
}

function toBase64Url(bytes) {
  let bin = '';
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

async function signToken(payloadObj, secret) {
  const enc = new TextEncoder();
  const payloadB64 = toBase64Url(enc.encode(JSON.stringify(payloadObj)));
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payloadB64));
  return `${payloadB64}.${toBase64Url(sig)}`;
}

async function verifyToken(token, secret) {
  if (!token || !secret || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB4, sigB64] = parts;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
  );
  const valid = await crypto.subtle.verify('HMAC', key, fromBase64Url(sigB64), enc.encode(payloadB4));
  if (!valid) return null;
  const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB4)));
  if (!payload.exp || Date.now() > payload.exp) return null;
  return payload;
}

async function requireAdmin(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  const secret = env.TOKEN_SECRET || env.ADMIN_PIN;
  if (!secret) return null;
  return await verifyToken(token, secret);
}

async function ensureCoreTables(db) {
  if (!db) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS exhibits (
      id INTEGER PRIMARY KEY,
      stage INTEGER DEFAULT 0,
      is_van_mieu_glass INTEGER DEFAULT 0,
      is_sa_ban INTEGER DEFAULT 0,
      map_x REAL DEFAULT 0,
      map_z REAL DEFAULT 0,
      look_angle REAL DEFAULT 0,
      portrait_url TEXT DEFAULT '',
      portrait_fallback_url TEXT DEFAULT '',
      badge TEXT DEFAULT '',
      title TEXT DEFAULT '',
      author TEXT DEFAULT '',
      caption TEXT DEFAULT '',
      wall_preview TEXT DEFAULT '',
      bio TEXT DEFAULT '',
      work_heading TEXT DEFAULT '',
      work_source_type TEXT DEFAULT '',
      full_text TEXT DEFAULT '',
      audio_url TEXT DEFAULT '',
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS tour_stations (
      sort_order INTEGER PRIMARY KEY,
      id TEXT,
      title TEXT DEFAULT '',
      exhibit_idx INTEGER,
      waypoints_json TEXT DEFAULT '[[0,15.8]]',
      face_json TEXT DEFAULT '[0,18.2]',
      speech TEXT DEFAULT '',
      audio_url TEXT DEFAULT '',
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT DEFAULT '',
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS feedbacks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      visitor_name TEXT NOT NULL DEFAULT 'Khách tham quan',
      rating INTEGER NOT NULL DEFAULT 5,
      tags TEXT DEFAULT '',
      comment TEXT NOT NULL DEFAULT '',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`),
  ]);
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (!path.startsWith('/api/')) {
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return new Response('Không tìm thấy giao diện tĩnh (chưa gắn ASSETS).', { status: 404 });
    }

    try {
      // 0. Media Proxy CORS-safe từ Supabase Storage (hỗ trợ cả ảnh 3D và Range stream cho Audio)
      if (request.method === 'GET' && path.startsWith('/api/media/')) {
        const { baseUrl, secretKey, bucket } = getSupabaseConfig(env);
        if (!baseUrl || !secretKey) {
          return jsonRes({ ok: false, error: 'Chưa cấu hình SUPABASE_URL hoặc SUPABASE_SECRET_KEY trên Worker.' }, 500);
        }
        const rawSubPath = path.slice('/api/media/'.length);
        const objectPath = decodeURIComponent(rawSubPath).replace(/^\/+/, '');
        if (!objectPath || objectPath.includes('..')) {
          return jsonRes({ ok: false, error: 'Đường dẫn media không hợp lệ.' }, 400);
        }

        const encodedPath = objectPath.split('/').map(seg => encodeURIComponent(seg)).join('/');
        const reqHeaders = buildSupabaseHeaders(secretKey);
        const rangeHeader = request.headers.get('Range');
        if (rangeHeader) reqHeaders['Range'] = rangeHeader;

        // Thử lần lượt public -> authenticated -> object gốc để chắc chắn 100% tải được
        const candidates = [
          { url: `${baseUrl}/storage/v1/object/public/${bucket}/${encodedPath}`, headers: rangeHeader ? { Range: rangeHeader } : {} },
          { url: `${baseUrl}/storage/v1/object/authenticated/${bucket}/${encodedPath}`, headers: reqHeaders },
          { url: `${baseUrl}/storage/v1/object/${bucket}/${encodedPath}`, headers: reqHeaders },
        ];

        let sbRes = null;
        for (const cand of candidates) {
          const r = await fetch(cand.url, { method: 'GET', headers: cand.headers });
          if (r.ok || r.status === 206) {
            sbRes = r;
            break;
          }
          sbRes = r;
        }

        if (!sbRes || (!sbRes.ok && sbRes.status !== 206)) {
          return new Response('Không tìm thấy file media trên Supabase.', { status: sbRes?.status || 404, headers: CORS_HEADERS });
        }

        const respHeaders = new Headers(CORS_HEADERS);
        const extMatch = objectPath.match(/\.([a-zA-Z0-9]+)$/);
        const ext = extMatch ? extMatch[1].toLowerCase() : '';
        respHeaders.set('Content-Type', sbRes.headers.get('Content-Type') || inferContentType(ext, ''));
        respHeaders.set('Cache-Control', 'public, max-age=86400');
        respHeaders.set('Accept-Ranges', sbRes.headers.get('Accept-Ranges') || 'bytes');
        const contentRange = sbRes.headers.get('Content-Range');
        const contentLength = sbRes.headers.get('Content-Length');
        if (contentRange) respHeaders.set('Content-Range', contentRange);
        if (contentLength) respHeaders.set('Content-Length', contentLength);

        return new Response(sbRes.body, { status: sbRes.status, headers: respHeaders });
      }

      // 1. Kiểm tra sức khỏe hệ thống (D1 + Supabase Bucket)
      if (request.method === 'GET' && path === '/api/health') {
        let exhibitsCount = 0, stationsCount = 0, feedbacksCount = 0;
        let dbReady = false, dbError = null;

        if (env.DB) {
          try {
            await ensureCoreTables(env.DB);
            const exC = await env.DB.prepare('SELECT COUNT(*) AS c FROM exhibits').first();
            const stC = await env.DB.prepare('SELECT COUNT(*) AS c FROM tour_stations').first();
            const fbC = await env.DB.prepare('SELECT COUNT(*) AS c FROM feedbacks').first();
            exhibitsCount = exC?.c ?? 0;
            stationsCount = stC?.c ?? 0;
            feedbacksCount = fbC?.c ?? 0;
            dbReady = true;
          } catch (e) {
            dbError = e.message;
          }
        }

        const { baseUrl, secretKey, bucket } = getSupabaseConfig(env);
        let supabaseReady = false, supabaseError = null;
        if (!baseUrl || !secretKey) {
          supabaseError = 'Thiếu biến môi trường SUPABASE_URL hoặc SUPABASE_SECRET_KEY trên Worker.';
        } else if (secretKey.startsWith('sb_publishable_')) {
          supabaseError = 'Bạn đang điền nhầm Publishable key (sb_publishable_...) vào SUPABASE_SECRET_KEY! Phải dùng Secret key (sb_secret_... hoặc service_role eyJ...).';
        } else {
          try {
            const bRes = await fetch(`${baseUrl}/storage/v1/bucket/${bucket}`, {
              method: 'GET',
              headers: buildSupabaseHeaders(secretKey),
            });
            if (bRes.ok) {
              supabaseReady = true;
            } else {
              const txt = await bRes.text();
              supabaseError = `Supabase (${bRes.status}): ${txt}`;
            }
          } catch (e) {
            supabaseError = `Không kết nối được Supabase: ${e.message}`;
          }
        }

        return jsonRes({
          ok: true,
          message: 'Bảo Tàng Văn Học Đồng Nai API hoạt động tốt!',
          hasDB: !!env.DB,
          dbReady,
          dbError,
          exhibitsCount,
          stationsCount,
          feedbacksCount,
          hasAdminPin: !!env.ADMIN_PIN,
          hasSupabase: !!(baseUrl && secretKey),
          supabaseReady,
          supabaseError,
          bucket,
        });
      }

      // 2. Lấy dữ liệu bảo tàng (Công khai)
      if (request.method === 'GET' && path === '/api/museum-data') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (biến DB) cho Worker.' }, 500);
        await ensureCoreTables(env.DB);
        const exRes = await env.DB.prepare('SELECT * FROM exhibits ORDER BY id ASC').all();
        const stRes = await env.DB.prepare('SELECT * FROM tour_stations ORDER BY sort_order ASC').all();
        const setRes = await env.DB.prepare('SELECT key, value FROM settings').all();

        const settings = {};
        for (const row of setRes.results || []) settings[row.key] = row.value;

        let feedbackSummary = { total: 0, avgRating: 5 };
        try {
          const stat = await env.DB.prepare('SELECT COUNT(*) AS total, AVG(rating) AS avg_rating FROM feedbacks').first();
          feedbackSummary = {
            total: stat?.total ?? 0,
            avgRating: stat?.avg_rating ? Number(Number(stat.avg_rating).toFixed(1)) : 5,
          };
        } catch (e) {}

        return jsonRes({
          ok: true,
          exhibits: exRes.results || [],
          tourStations: stRes.results || [],
          settings,
          feedbackSummary,
        });
      }

      // 2b. Lấy danh sách Đánh giá & Góp ý (Công khai)
      if (request.method === 'GET' && path === '/api/feedback') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1.' }, 500);
        await ensureCoreTables(env.DB);
        const listRes = await env.DB.prepare(
          'SELECT id, visitor_name, rating, tags, comment, created_at FROM feedbacks ORDER BY id DESC LIMIT 60'
        ).all();
        const stat = await env.DB.prepare('SELECT COUNT(*) AS total, AVG(rating) AS avg_rating FROM feedbacks').first();
        return jsonRes({
          ok: true,
          total: stat?.total ?? 0,
          avgRating: stat?.avg_rating ? Number(Number(stat.avg_rating).toFixed(1)) : 5,
          items: listRes.results || [],
        });
      }

      // 2c. Khách tham quan gửi Đánh giá & Góp ý (Công khai)
      if (request.method === 'POST' && path === '/api/feedback') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1.' }, 500);
        await ensureCoreTables(env.DB);
        const b = await request.json().catch(() => ({}));
        const visitorName = String(b.visitorName || 'Khách tham quan').trim().slice(0, 80) || 'Khách tham quan';
        const rating = Math.max(1, Math.min(5, parseInt(b.rating, 10) || 5));
        const tags = Array.isArray(b.tags) ? b.tags.map(t => String(t).trim()).filter(Boolean).slice(0, 6).join(', ') : String(b.tags || '').slice(0, 180);
        const comment = String(b.comment || '').trim().slice(0, 1200);

        if (!comment && !tags) {
          return jsonRes({ ok: false, error: 'Vui lòng chọn tiêu chí hoặc nhập lời góp ý.' }, 400);
        }

        const ins = await env.DB.prepare(
          'INSERT INTO feedbacks (visitor_name, rating, tags, comment) VALUES (?, ?, ?, ?)'
        ).bind(visitorName, rating, tags, comment || '(Đánh giá sao nhanh)').run();

        return jsonRes({ ok: true, id: ins.meta?.last_row_id || null });
      }

      // 3. Đăng nhập Quản trị viên (Mật khẩu 12 chữ số)
      if (request.method === 'POST' && path === '/api/admin/login') {
        const ip = request.headers.get('cf-connecting-ip') || 'unknown';
        const now = Date.now();
        const rec = loginAttempts.get(ip) || { count: 0, lockUntil: 0 };

        if (rec.lockUntil > now) {
          const waitSec = Math.ceil((rec.lockUntil - now) / 1000);
          return jsonRes({ ok: false, error: `Nhập sai quá 5 lần. Vui lòng thử lại sau ${waitSec} giây.` }, 429);
        }

        const body = await request.json().catch(() => ({}));
        const pin = String(body.pin || '').trim();
        if (!/^\d{12}$/.test(pin)) {
          return jsonRes({ ok: false, error: 'Mật khẩu phải gồm đúng 12 chữ số.' }, 400);
        }

        if (!env.ADMIN_PIN) {
          return jsonRes({ ok: false, error: 'Máy chủ chưa cài đặt biến ADMIN_PIN.' }, 500);
        }

        if (pin !== String(env.ADMIN_PIN).trim()) {
          rec.count += 1;
          if (rec.count >= 5) {
            rec.lockUntil = now + 3 * 60 * 1000;
            rec.count = 0;
          }
          loginAttempts.set(ip, rec);
          return jsonRes({ ok: false, error: 'Mật khẩu 12 chữ số không chính xác!' }, 401);
        }

        loginAttempts.delete(ip);
        const secret = env.TOKEN_SECRET || env.ADMIN_PIN;
        const exp = now + 6 * 60 * 60 * 1000;
        const token = await signToken({ role: 'admin', exp }, secret);
        return jsonRes({ ok: true, token, expiresAt: exp });
      }

      // === CÁC API QUẢN TRỊ BÊN DƯỚI BẮT BUỘC PHẢI CÓ TOKEN HỢP LỆ ===
      const admin = await requireAdmin(request, env);
      if (!admin) {
        return jsonRes({ ok: false, error: 'Phiên đăng nhập hết hạn hoặc không hợp lệ.' }, 401);
      }

      // 4. Kiểm tra Token còn hạn
      if (request.method === 'GET' && path === '/api/admin/verify') {
        return jsonRes({ ok: true, expiresAt: admin.exp });
      }

      // 5. Nạp dữ liệu gốc vào D1
      if (request.method === 'POST' && path === '/api/admin/seed') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (DB).' }, 500);
        await ensureCoreTables(env.DB);
        const body = await request.json().catch(() => ({}));
        const exhibits = Array.isArray(body.exhibits) ? body.exhibits : [];
        const stations = Array.isArray(body.tourStations) ? body.tourStations : [];
        const force = !!body.force;
        const stmts = [];

        const exSql = force
          ? `INSERT OR REPLACE INTO exhibits (id, stage, is_van_mieu_glass, is_sa_ban, map_x, map_z, look_angle, portrait_url, portrait_fallback_url, badge, title, author, caption, wall_preview, bio, work_heading, work_source_type, full_text, audio_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          : `INSERT OR IGNORE INTO exhibits (id, stage, is_van_mieu_glass, is_sa_ban, map_x, map_z, look_angle, portrait_url, portrait_fallback_url, badge, title, author, caption, wall_preview, bio, work_heading, work_source_type, full_text, audio_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`;

        for (const ex of exhibits) {
          stmts.push(
            env.DB.prepare(exSql).bind(
              ex.id, ex.stage ?? 0, ex.isVanMieuGlass ? 1 : 0, ex.isSaBan ? 1 : 0,
              ex.mapPos?.[0] ?? 0, ex.mapPos?.[1] ?? 0, ex.lookAngle ?? 0,
              ex.portraitUrl || '', ex.portraitFallbackUrl || '',
              ex.badge || '', ex.title || '', ex.author || '', ex.caption || '',
              ex.wallPreview || '', ex.bio || '', ex.workHeading || '',
              ex.workSourceType || '', ex.fullText || '', ex.audioUrl || ''
            )
          );
        }

        const stSql = force
          ? `INSERT OR REPLACE INTO tour_stations (sort_order, id, title, exhibit_idx, waypoints_json, face_json, speech, audio_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          : `INSERT OR IGNORE INTO tour_stations (sort_order, id, title, exhibit_idx, waypoints_json, face_json, speech, audio_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`;

        stations.forEach((st, idx) => {
          stmts.push(
            env.DB.prepare(stSql).bind(
              idx + 1, st.id || `st_${idx + 1}`, st.title || '',
              st.exhibitIdx === null || st.exhibitIdx === undefined ? null : st.exhibitIdx,
              JSON.stringify(st.waypoints || [[0, 15.8]]), JSON.stringify(st.face || [0, 18.2]),
              st.speech || '', st.audioUrl || ''
            )
          );
        });

        stmts.push(
          env.DB.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('bgm_url', 'Hello%20Vietnam.mp3')`),
          env.DB.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('bgm_name', 'Hello Vietnam (Mặc định)')`),
          env.DB.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('guide_name', 'HDV Mai Anh')`)
        );

        if (stmts.length > 0) await env.DB.batch(stmts);
        return jsonRes({ ok: true, count: stmts.length });
      }

      // 6. Cập nhật hoặc tự chèn Khung tranh / Lồng kính (UPSERT an toàn)
      const exMatch = path.match(/^\/api\/admin\/exhibits\/(\d+)$/);
      if (request.method === 'PUT' && exMatch) {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (DB).' }, 500);
        await ensureCoreTables(env.DB);
        const id = parseInt(exMatch[1], 10);
        const b = await request.json().catch(() => ({}));

        const existing = await env.DB.prepare('SELECT id FROM exhibits WHERE id = ?').bind(id).first();
        if (existing) {
          const res = await env.DB.prepare(
            `UPDATE exhibits SET
              badge = ?, title = ?, author = ?, caption = ?,
              portrait_url = ?, portrait_fallback_url = ?,
              wall_preview = ?, bio = ?, work_heading = ?,
              work_source_type = ?, full_text = ?, audio_url = ?,
              updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          ).bind(
            b.badge ?? '', b.title ?? '', b.author ?? '', b.caption ?? '',
            b.portraitUrl ?? '', b.portraitFallbackUrl ?? '',
            b.wallPreview ?? '', b.bio ?? '', b.workHeading ?? '',
            b.workSourceType ?? '', b.fullText ?? '', b.audioUrl ?? '', id
          ).run();
          return jsonRes({ ok: true, mode: 'update', changes: res.meta?.changes ?? 1 });
        } else {
          const res = await env.DB.prepare(
            `INSERT INTO exhibits (
              id, stage, is_van_mieu_glass, is_sa_ban, map_x, map_z, look_angle,
              portrait_url, portrait_fallback_url, badge, title, author, caption,
              wall_preview, bio, work_heading, work_source_type, full_text, audio_url
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            id, b.stage ?? 0, b.isVanMieuGlass ? 1 : 0, b.isSaBan ? 1 : 0,
            b.mapPos?.[0] ?? 0, b.mapPos?.[1] ?? 0, b.lookAngle ?? 0,
            b.portraitUrl ?? '', b.portraitFallbackUrl ?? '',
            b.badge ?? '', b.title ?? '', b.author ?? '', b.caption ?? '',
            b.wallPreview ?? '', b.bio ?? '', b.workHeading ?? '',
            b.workSourceType ?? '', b.fullText ?? '', b.audioUrl ?? ''
          ).run();
          return jsonRes({ ok: true, mode: 'insert', changes: res.meta?.changes ?? 1 });
        }
      }

      // 7. Cập nhật Chặng Hướng dẫn viên
      const stMatch = path.match(/^\/api\/admin\/stations\/(\d+)$/);
      if (request.method === 'PUT' && stMatch) {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (DB).' }, 500);
        await ensureCoreTables(env.DB);
        const sortOrder = parseInt(stMatch[1], 10);
        const b = await request.json().catch(() => ({}));

        const waypointsJson = b.waypoints !== undefined ? JSON.stringify(b.waypoints) : null;
        const faceJson = b.face !== undefined ? JSON.stringify(b.face) : null;
        const hasExIdx = b.exhibitIdx !== undefined;
        const exIdxVal = (b.exhibitIdx === null || b.exhibitIdx === '' || b.exhibitIdx === undefined) ? null : parseInt(b.exhibitIdx, 10);

        const existing = await env.DB.prepare('SELECT sort_order, exhibit_idx, waypoints_json, face_json FROM tour_stations WHERE sort_order = ?').bind(sortOrder).first();
        if (existing) {
          const finalExIdx = hasExIdx ? (Number.isNaN(exIdxVal) ? null : exIdxVal) : existing.exhibit_idx;
          const finalWp = waypointsJson || existing.waypoints_json || '[[0,15.8]]';
          const finalFace = faceJson || existing.face_json || '[0,18.2]';
          const res = await env.DB.prepare(
            `UPDATE tour_stations SET
              title = ?, speech = ?, audio_url = ?,
              exhibit_idx = ?, waypoints_json = ?, face_json = ?,
              updated_at = CURRENT_TIMESTAMP
             WHERE sort_order = ?`
          ).bind(b.title ?? '', b.speech ?? '', b.audioUrl ?? '', finalExIdx, finalWp, finalFace, sortOrder).run();
          return jsonRes({ ok: true, mode: 'update', changes: res.meta?.changes ?? 1 });
        } else {
          const res = await env.DB.prepare(
            `INSERT INTO tour_stations (sort_order, id, title, exhibit_idx, waypoints_json, face_json, speech, audio_url)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            sortOrder, b.id || `st_${sortOrder}`, b.title ?? '',
            hasExIdx && !Number.isNaN(exIdxVal) ? exIdxVal : null,
            waypointsJson || '[[0,15.8]]', faceJson || '[0,18.2]', b.speech ?? '', b.audioUrl ?? ''
          ).run();
          return jsonRes({ ok: true, mode: 'insert', changes: res.meta?.changes ?? 1 });
        }
      }

      // 8. Cập nhật Cài đặt (Nhạc nền + Tên HDV)
      if (request.method === 'PUT' && path === '/api/admin/settings') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (DB).' }, 500);
        await ensureCoreTables(env.DB);
        const b = await request.json().catch(() => ({}));
        const stmts = [];
        if (b.bgm_url !== undefined) {
          stmts.push(env.DB.prepare(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('bgm_url', ?, CURRENT_TIMESTAMP)`).bind(String(b.bgm_url).trim()));
        }
        if (b.bgm_name !== undefined) {
          stmts.push(env.DB.prepare(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('bgm_name', ?, CURRENT_TIMESTAMP)`).bind(String(b.bgm_name).trim()));
        }
        if (b.guide_name !== undefined) {
          stmts.push(env.DB.prepare(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('guide_name', ?, CURRENT_TIMESTAMP)`).bind(String(b.guide_name).trim().slice(0, 40) || 'HDV Mai Anh'));
        }
        if (stmts.length > 0) await env.DB.batch(stmts);
        return jsonRes({ ok: true });
      }

      // 8b. Quản trị viên xóa góp ý
      const fbDelMatch = path.match(/^\/api\/admin\/feedback\/(\d+)$/);
      if (request.method === 'DELETE' && fbDelMatch) {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (DB).' }, 500);
        await ensureCoreTables(env.DB);
        const id = parseInt(fbDelMatch[1], 10);
        await env.DB.prepare('DELETE FROM feedbacks WHERE id = ?').bind(id).run();
        return jsonRes({ ok: true });
      }

      // 9. Upload Ảnh / File Ghi âm / Nhạc nền lên Supabase Storage
      if (request.method === 'POST' && path === '/api/admin/upload') {
        const { baseUrl, secretKey, bucket } = getSupabaseConfig(env);
        if (!baseUrl || !secretKey) {
          return jsonRes({ ok: false, error: 'Chưa cấu hình SUPABASE_URL hoặc SUPABASE_SECRET_KEY trên Worker.' }, 500);
        }
        if (secretKey.startsWith('sb_publishable_')) {
          return jsonRes({ ok: false, error: 'SUPABASE_SECRET_KEY đang là Publishable key. Hãy đổi sang Secret key (sb_secret_... hoặc service_role).' }, 500);
        }

        const form = await request.formData();
        const file = form.get('file');
        const folderRaw = String(form.get('folder') || 'misc').replace(/[^a-zA-Z0-9_-]/g, '') || 'misc';

        if (!file || typeof file === 'string') return jsonRes({ ok: false, error: 'Không tìm thấy file tải lên.' }, 400);
        if (file.size > MAX_UPLOAD_BYTES) return jsonRes({ ok: false, error: 'File vượt quá giới hạn 30MB.' }, 400);

        const origName = file.name || 'file';
        const extMatch = origName.match(/\.([a-zA-Z0-9]+)$/);
        const ext = extMatch ? extMatch[1].toLowerCase() : 'bin';
        const contentType = inferContentType(ext, file.type);

        const rand = crypto.randomUUID().slice(0, 8);
        const objectPath = `${folderRaw}/${Date.now()}-${rand}.${ext}`;
        const uploadUrl = `${baseUrl}/storage/v1/object/${bucket}/${objectPath}`;
        const fileBuf = await file.arrayBuffer();

        const doUpload = async (ct) => fetch(uploadUrl, {
          method: 'POST',
          headers: buildSupabaseHeaders(secretKey, {
            'Content-Type': ct,
            'x-upsert': 'true',
          }),
          body: fileBuf,
        });

        let sbRes = await doUpload(contentType);

        if (!sbRes.ok) {
          let errTxt = await sbRes.text();
          // Tự tạo bucket nếu chưa tồn tại
          if (sbRes.status === 404 || /bucket/i.test(errTxt)) {
            await fetch(`${baseUrl}/storage/v1/bucket`, {
              method: 'POST',
              headers: buildSupabaseHeaders(secretKey, { 'Content-Type': 'application/json' }),
              body: JSON.stringify({ id: bucket, name: bucket, public: true }),
            });
            sbRes = await doUpload(contentType);
            if (!sbRes.ok) errTxt = await sbRes.text();
          }
          // Nếu bucket giới hạn MIME type -> thử lại bằng application/octet-stream
          if (!sbRes.ok && (sbRes.status === 415 || /mime/i.test(errTxt))) {
            sbRes = await doUpload('application/octet-stream');
            if (!sbRes.ok) errTxt = await sbRes.text();
          }
          if (!sbRes.ok) {
            return jsonRes({ ok: false, error: `Lỗi Supabase Storage (${sbRes.status}): ${errTxt}` }, 500);
          }
        }

        const proxyUrl = `${url.origin}/api/media/${objectPath}`;
        return jsonRes({
          ok: true,
          url: proxyUrl,
          proxyUrl,
          fileName: origName,
          contentType,
        });
      }

      return jsonRes({ ok: false, error: 'Không tìm thấy đường dẫn API.' }, 404);
    } catch (err) {
      return jsonRes({ ok: false, error: err.message || 'Lỗi máy chủ Worker.' }, 500);
    }
  },
};
