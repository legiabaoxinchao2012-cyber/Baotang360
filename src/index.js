const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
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
  mp3: 'audio/mpeg',
  m4a: 'audio/mp4',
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
  const [payloadB64, sigB64] = parts;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
  );
  const valid = await crypto.subtle.verify('HMAC', key, fromBase64Url(sigB64), enc.encode(payloadB64));
  if (!valid) return null;
  const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64)));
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

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    // Phục vụ file tĩnh (index.html, Hello Vietnam.mp3...) cho mọi đường dẫn ngoài /api/
    if (!path.startsWith('/api/')) {
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return new Response('Không tìm thấy giao diện tĩnh (chưa gắn ASSETS).', { status: 404 });
    }

    try {
      // 1. Kiểm tra sức khỏe hệ thống
      if (request.method === 'GET' && path === '/api/health') {
        let exhibitsCount = 0;
        let stationsCount = 0;
        let dbReady = false;
        let dbError = null;

        if (env.DB) {
          try {
            const exC = await env.DB.prepare('SELECT COUNT(*) AS c FROM exhibits').first();
            const stC = await env.DB.prepare('SELECT COUNT(*) AS c FROM tour_stations').first();
            exhibitsCount = exC?.c ?? 0;
            stationsCount = stC?.c ?? 0;
            dbReady = true;
          } catch (e) {
            dbError = e.message;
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
          hasAdminPin: !!env.ADMIN_PIN,
          hasSupabase: !!(env.SUPABASE_URL && env.SUPABASE_SECRET_KEY),
        });
      }

      // 2. Lấy dữ liệu bảo tàng (Công khai)
      if (request.method === 'GET' && path === '/api/museum-data') {
        if (!env.DB) {
          return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (biến DB) cho Worker.' }, 500);
        }
        const exRes = await env.DB.prepare('SELECT * FROM exhibits ORDER BY id ASC').all();
        const stRes = await env.DB.prepare('SELECT * FROM tour_stations ORDER BY sort_order ASC').all();
        const setRes = await env.DB.prepare('SELECT key, value FROM settings').all();

        const settings = {};
        for (const row of setRes.results || []) settings[row.key] = row.value;

        return jsonRes({
          ok: true,
          exhibits: exRes.results || [],
          tourStations: stRes.results || [],
          settings,
        });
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
              JSON.stringify(st.waypoints || [[0, 12]]), JSON.stringify(st.face || [0, 14]),
              st.speech || '', st.audioUrl || ''
            )
          );
        });

        stmts.push(
          env.DB.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('bgm_url', 'Hello%20Vietnam.mp3')`),
          env.DB.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('bgm_name', 'Hello Vietnam (Mặc định)')`)
        );

        if (stmts.length > 0) await env.DB.batch(stmts);
        return jsonRes({ ok: true, count: stmts.length });
      }

      // 6. Cập nhật Khung tranh / Lồng kính
      const exMatch = path.match(/^\/api\/admin\/exhibits\/(\d+)$/);
      if (request.method === 'PUT' && exMatch) {
        const id = parseInt(exMatch[1], 10);
        const b = await request.json();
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
        return jsonRes({ ok: true, changes: res.meta?.changes ?? 1 });
      }

      // 7. Cập nhật Chặng Hướng dẫn viên
      const stMatch = path.match(/^\/api\/admin\/stations\/(\d+)$/);
      if (request.method === 'PUT' && stMatch) {
        const sortOrder = parseInt(stMatch[1], 10);
        const b = await request.json();
        const res = await env.DB.prepare(
          `UPDATE tour_stations SET title = ?, speech = ?, audio_url = ?, updated_at = CURRENT_TIMESTAMP WHERE sort_order = ?`
        ).bind(b.title ?? '', b.speech ?? '', b.audioUrl ?? '', sortOrder).run();
        return jsonRes({ ok: true, changes: res.meta?.changes ?? 1 });
      }

      // 8. Cập nhật Nhạc nền Web
      if (request.method === 'PUT' && path === '/api/admin/settings') {
        const b = await request.json();
        const stmts = [];
        if (b.bgm_url !== undefined) {
          stmts.push(env.DB.prepare(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('bgm_url', ?, CURRENT_TIMESTAMP)`).bind(String(b.bgm_url).trim()));
        }
        if (b.bgm_name !== undefined) {
          stmts.push(env.DB.prepare(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('bgm_name', ?, CURRENT_TIMESTAMP)`).bind(String(b.bgm_name).trim()));
        }
        if (stmts.length > 0) await env.DB.batch(stmts);
        return jsonRes({ ok: true });
      }

      // 9. Upload Ảnh / File Ghi âm / Nhạc nền lên Supabase Storage
      if (request.method === 'POST' && path === '/api/admin/upload') {
        if (!env.SUPABASE_URL || !env.SUPABASE_SECRET_KEY) {
          return jsonRes({ ok: false, error: 'Chưa cấu hình SUPABASE_URL hoặc SUPABASE_SECRET_KEY trên Worker.' }, 500);
        }
        const form = await request.formData();
        const file = form.get('file');
        const folderRaw = String(form.get('folder') || 'misc').replace(/[^a-zA-Z0-9_-]/g, '');

        if (!file || typeof file === 'string') return jsonRes({ ok: false, error: 'Không tìm thấy file tải lên.' }, 400);
        if (file.size > MAX_UPLOAD_BYTES) return jsonRes({ ok: false, error: 'File vượt quá giới hạn 30MB.' }, 400);

        const origName = file.name || 'file';
        const extMatch = origName.match(/\.([a-zA-Z0-9]+)$/);
        const ext = extMatch ? extMatch[1].toLowerCase() : 'bin';
        const contentType = inferContentType(ext, file.type);

        const rand = crypto.randomUUID().slice(0, 8);
        const objectPath = `${folderRaw}/${Date.now()}-${rand}.${ext}`;
        const bucket = env.SUPABASE_BUCKET || 'museum-media';
        const baseUrl = env.SUPABASE_URL.replace(/\/$/, '');
        const uploadUrl = `${baseUrl}/storage/v1/object/${bucket}/${objectPath}`;

        const headers = {
          'apikey': env.SUPABASE_SECRET_KEY,
          'Content-Type': contentType,
          'x-upsert': 'true',
        };
        if (env.SUPABASE_SECRET_KEY.startsWith('eyJ')) {
          headers['Authorization'] = `Bearer ${env.SUPABASE_SECRET_KEY}`;
        }

        const sbRes = await fetch(uploadUrl, {
          method: 'POST',
          headers,
          body: await file.arrayBuffer(),
        });

        if (!sbRes.ok) {
          const errTxt = await sbRes.text();
          return jsonRes({ ok: false, error: `Lỗi Supabase Storage (${sbRes.status}): ${errTxt}` }, 500);
        }

        const publicUrl = `${baseUrl}/storage/v1/object/public/${bucket}/${objectPath}`;
        return jsonRes({ ok: true, url: publicUrl, fileName: origName, contentType });
      }

      return jsonRes({ ok: false, error: 'Không tìm thấy đường dẫn API.' }, 404);
    } catch (err) {
      return jsonRes({ ok: false, error: err.message || 'Lỗi máy chủ Worker.' }, 500);
    }
  },
};
