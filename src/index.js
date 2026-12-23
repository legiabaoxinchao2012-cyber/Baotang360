const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, HEAD, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, Range',
  'Access-Control-Expose-Headers': 'Content-Range, Content-Length, Accept-Ranges',
};

const MAX_UPLOAD_BYTES = 30 * 1024 * 1024; // Giới hạn 30MB qua Supabase
const MAX_D1_UPLOAD_BYTES = 15 * 1024 * 1024; // Giới hạn 15MB/file khi lưu D1
const D1_CHUNK_BYTES = 450 * 1024; // 450KB mỗi mảnh
const loginAttempts = new Map();
let tablesEnsured = false;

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

// Hỗ trợ cả key mới (sb_secret_...: chỉ gửi apikey) và key JWT cũ (eyJ...: gửi apikey + Authorization)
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

function bytesToBase64(bytes) {
  let bin = '';
  const sliceSize = 8192;
  for (let i = 0; i < bytes.length; i += sliceSize) {
    bin += String.fromCharCode(...bytes.subarray(i, i + sliceSize));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const len = bin.length;
  const arr = new Uint8Array(len);
  for (let i = 0; i < len; i++) arr[i] = bin.charCodeAt(i);
  return arr;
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
  try {
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64)));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

async function requireAdmin(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  const secret = env.TOKEN_SECRET || env.ADMIN_PIN;
  if (!secret) return null;
  return await verifyToken(token, secret);
}

async function ensureCoreTables(db, force = false) {
  if (!db || (tablesEnsured && !force)) return;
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
    db.prepare(`CREATE TABLE IF NOT EXISTS media_files (
      id TEXT PRIMARY KEY,
      file_name TEXT DEFAULT '',
      content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
      total_size INTEGER NOT NULL DEFAULT 0,
      chunk_count INTEGER NOT NULL DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS media_chunks (
      file_id TEXT NOT NULL,
      chunk_index INTEGER NOT NULL,
      data_b64 TEXT NOT NULL,
      PRIMARY KEY (file_id, chunk_index)
    )`),
  ]);
  tablesEnsured = true;
}

// Lưu từng nhóm 2 chunk một để tránh lỗi vượt giới hạn payload batch của D1
async function saveMediaToD1(db, fileId, origName, contentType, bytes) {
  await ensureCoreTables(db);
  const totalSize = bytes.length;
  const chunkCount = Math.max(1, Math.ceil(totalSize / D1_CHUNK_BYTES));

  await db.batch([
    db.prepare(`DELETE FROM media_chunks WHERE file_id = ?`).bind(fileId),
    db.prepare(
      `INSERT OR REPLACE INTO media_files (id, file_name, content_type, total_size, chunk_count) VALUES (?, ?, ?, ?, ?)`
    ).bind(fileId, origName, contentType, totalSize, chunkCount),
  ]);

  const CHUNK_BATCH = 2;
  for (let i = 0; i < chunkCount; i += CHUNK_BATCH) {
    const stmts = [];
    for (let j = i; j < Math.min(chunkCount, i + CHUNK_BATCH); j++) {
      const start = j * D1_CHUNK_BYTES;
      const end = Math.min(totalSize, start + D1_CHUNK_BYTES);
      const b64 = bytesToBase64(bytes.subarray(start, end));
      stmts.push(
        db.prepare(`INSERT OR REPLACE INTO media_chunks (file_id, chunk_index, data_b64) VALUES (?, ?, ?)`).bind(fileId, j, b64)
      );
    }
    if (stmts.length > 0) await db.batch(stmts);
  }
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const isGetOrHead = request.method === 'GET' || request.method === 'HEAD';

    if (!path.startsWith('/api/')) {
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return new Response('Không tìm thấy giao diện tĩnh (chưa gắn ASSETS).', { status: 404 });
    }

    try {
      // 0A. Phục vụ file Ảnh / Âm thanh lưu trực tiếp trong D1 (hỗ trợ HEAD + Range + Stream)
      if (isGetOrHead && path.startsWith('/api/media/d1/')) {
        if (!env.DB) return new Response('Chưa gắn Database D1.', { status: 500, headers: CORS_HEADERS });
        await ensureCoreTables(env.DB);
        const fileId = decodeURIComponent(path.slice('/api/media/d1/'.length)).split('/')[0].replace(/[^a-zA-Z0-9._-]/g, '');
        if (!fileId) return new Response('Mã file không hợp lệ.', { status: 400, headers: CORS_HEADERS });

        const meta = await env.DB.prepare(
          'SELECT content_type, total_size, chunk_count FROM media_files WHERE id = ?'
        ).bind(fileId).first();
        if (!meta) return new Response('Không tìm thấy file media.', { status: 404, headers: CORS_HEADERS });

        const totalSize = Number(meta.total_size) || 0;
        const chunkCount = Number(meta.chunk_count) || 0;
        const contentType = meta.content_type || 'application/octet-stream';

        if (request.method === 'HEAD') {
          return new Response(null, {
            status: 200,
            headers: {
              'Content-Type': contentType,
              'Content-Length': String(totalSize),
              'Accept-Ranges': 'bytes',
              'Cache-Control': 'public, max-age=31536000, immutable',
              ...CORS_HEADERS,
            },
          });
        }

        const rangeHeader = request.headers.get('Range');
        if (rangeHeader && totalSize > 0) {
          const m = rangeHeader.match(/bytes=(\d*)-(\d*)/);
          if (m) {
            let start = m[1] !== '' ? parseInt(m[1], 10) : 0;
            let end = m[2] !== '' ? parseInt(m[2], 10) : totalSize - 1;
            if (m[1] === '' && m[2] !== '') {
              const suffixLen = parseInt(m[2], 10);
              start = Math.max(0, totalSize - suffixLen);
              end = totalSize - 1;
            }
            end = Math.min(totalSize - 1, end);

            if (start >= totalSize || start < 0 || start > end) {
              return new Response(null, {
                status: 416,
                headers: { 'Content-Range': `bytes */${totalSize}`, ...CORS_HEADERS },
              });
            }

            const firstChunk = Math.floor(start / D1_CHUNK_BYTES);
            const lastChunk = Math.floor(end / D1_CHUNK_BYTES);
            const chunksRes = await env.DB.prepare(
              'SELECT chunk_index, data_b64 FROM media_chunks WHERE file_id = ? AND chunk_index >= ? AND chunk_index <= ? ORDER BY chunk_index ASC'
            ).bind(fileId, firstChunk, lastChunk).all();

            const out = new Uint8Array(end - start + 1);
            let writeOffset = 0;
            for (const row of chunksRes.results || []) {
              const chunkBytes = base64ToBytes(row.data_b64);
              const chunkStartGlobal = row.chunk_index * D1_CHUNK_BYTES;
              const sliceFrom = Math.max(0, start - chunkStartGlobal);
              const sliceTo = Math.min(chunkBytes.length, end - chunkStartGlobal + 1);
              if (sliceTo > sliceFrom) {
                out.set(chunkBytes.subarray(sliceFrom, sliceTo), writeOffset);
                writeOffset += (sliceTo - sliceFrom);
              }
            }

            return new Response(out.subarray(0, writeOffset), {
              status: 206,
              headers: {
                'Content-Type': contentType,
                'Content-Range': `bytes ${start}-${end}/${totalSize}`,
                'Content-Length': String(writeOffset),
                'Accept-Ranges': 'bytes',
                'Cache-Control': 'public, max-age=31536000, immutable',
                ...CORS_HEADERS,
              },
            });
          }
        }

        const stream = new ReadableStream({
          async start(controller) {
            try {
              for (let idx = 0; idx < chunkCount; idx++) {
                const row = await env.DB.prepare(
                  'SELECT data_b64 FROM media_chunks WHERE file_id = ? AND chunk_index = ?'
                ).bind(fileId, idx).first();
                if (row && row.data_b64) {
                  controller.enqueue(base64ToBytes(row.data_b64));
                }
              }
              controller.close();
            } catch (e) {
              controller.error(e);
            }
          }
        });

        return new Response(stream, {
          status: 200,
          headers: {
            'Content-Type': contentType,
            'Content-Length': String(totalSize),
            'Accept-Ranges': 'bytes',
            'Cache-Control': 'public, max-age=31536000, immutable',
            ...CORS_HEADERS,
          },
        });
      }

      // 0B. Media Proxy CORS-safe từ Supabase Storage (hỗ trợ GET & HEAD)
      if (isGetOrHead && path.startsWith('/api/media/')) {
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

        const candidates = [
          { url: `${baseUrl}/storage/v1/object/public/${bucket}/${encodedPath}`, headers: rangeHeader ? { Range: rangeHeader } : {} },
          { url: `${baseUrl}/storage/v1/object/authenticated/${bucket}/${encodedPath}`, headers: reqHeaders },
          { url: `${baseUrl}/storage/v1/object/${bucket}/${encodedPath}`, headers: reqHeaders },
        ];

        let sbRes = null;
        for (const cand of candidates) {
          const r = await fetch(cand.url, { method: request.method, headers: cand.headers });
          if (r.ok || r.status === 206) { sbRes = r; break; }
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

        return new Response(request.method === 'HEAD' ? null : sbRes.body, { status: sbRes.status, headers: respHeaders });
      }

      // 1. Kiểm tra sức khỏe hệ thống
      if (request.method === 'GET' && path === '/api/health') {
        let exhibitsCount = 0, stationsCount = 0, feedbacksCount = 0;
        let dbReady = false, dbError = null;

        if (env.DB) {
          try {
            await ensureCoreTables(env.DB, true);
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
        const supabaseConfigured = !!(baseUrl && secretKey);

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
          hasTokenSecret: !!env.TOKEN_SECRET,
          hasSupabase: supabaseConfigured,
          supabaseReady: supabaseConfigured,
          storageMode: supabaseConfigured ? `Supabase (${bucket}) + D1 Dự phòng` : 'Cloudflare D1 Media Storage',
          bucket: supabaseConfigured ? bucket : 'Cloudflare D1 Media Storage',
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
        } catch {}

        return jsonRes({
          ok: true,
          exhibits: exRes.results || [],
          tourStations: stRes.results || [],
          settings,
          feedbackSummary,
        });
      }

      // 2a. Ghi nhận lượt tham quan
      if (request.method === 'POST' && path === '/api/visit') {
        if (!env.DB) return jsonRes({ ok: true, visits: 0 });
        await ensureCoreTables(env.DB);
        await env.DB.prepare(
          `INSERT INTO settings (key, value, updated_at) VALUES ('visitor_count', '1', CURRENT_TIMESTAMP)
           ON CONFLICT(key) DO UPDATE SET value = CAST(COALESCE(NULLIF(value, ''), '0') AS INTEGER) + 1, updated_at = CURRENT_TIMESTAMP`
        ).run();
        const row = await env.DB.prepare(`SELECT value FROM settings WHERE key = 'visitor_count'`).first();
        return jsonRes({ ok: true, visits: parseInt(row?.value || '0', 10) || 0 });
      }

      // 2b. Lấy danh sách Đánh giá & Góp ý
      if (request.method === 'GET' && path === '/api/feedback') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1.' }, 500);
        await ensureCoreTables(env.DB);
        const listRes = await env.DB.prepare(
          'SELECT id, visitor_name, rating, tags, comment, created_at FROM feedbacks ORDER BY id DESC LIMIT 80'
        ).all();
        const stat = await env.DB.prepare('SELECT COUNT(*) AS total, AVG(rating) AS avg_rating FROM feedbacks').first();
        return jsonRes({
          ok: true,
          total: stat?.total ?? 0,
          avgRating: stat?.avg_rating ? Number(Number(stat.avg_rating).toFixed(1)) : 5,
          items: listRes.results || [],
        });
      }

      // 2c. Khách gửi Đánh giá & Góp ý
      if (request.method === 'POST' && path === '/api/feedback') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1.' }, 500);
        await ensureCoreTables(env.DB);
        const b = await request.json().catch(() => ({}));
        const visitorName = String(b.visitorName || 'Khách tham quan').trim().slice(0, 80) || 'Khách tham quan';
        const rating = Math.max(1, Math.min(5, parseInt(b.rating, 10) || 5));
        const tags = Array.isArray(b.tags)
          ? b.tags.map(t => String(t).trim()).filter(Boolean).slice(0, 6).join(', ')
          : String(b.tags || '').slice(0, 180);
        const comment = String(b.comment || '').trim().slice(0, 1200);

        if (!comment && !tags) {
          return jsonRes({ ok: false, error: 'Vui lòng chọn tiêu chí hoặc nhập lời góp ý.' }, 400);
        }

        const ins = await env.DB.prepare(
          'INSERT INTO feedbacks (visitor_name, rating, tags, comment) VALUES (?, ?, ?, ?)'
        ).bind(visitorName, rating, tags, comment || '(Đánh giá sao nhanh)').run();

        return jsonRes({ ok: true, id: ins.meta?.last_row_id || null });
      }

      // 3. Đăng nhập Quản trị viên (12 chữ số)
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

      // 4b. Thống kê tổng quan cho QTV
      if (request.method === 'GET' && path === '/api/admin/stats') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1.' }, 500);
        await ensureCoreTables(env.DB);
        const visitRow = await env.DB.prepare(`SELECT value FROM settings WHERE key = 'visitor_count'`).first();
        const exRow = await env.DB.prepare('SELECT COUNT(*) AS c FROM exhibits').first();
        const stRow = await env.DB.prepare('SELECT COUNT(*) AS c FROM tour_stations').first();
        const mediaRow = await env.DB.prepare('SELECT COUNT(*) AS c, COALESCE(SUM(total_size), 0) AS bytes FROM media_files').first();
        const fbStats = await env.DB.prepare('SELECT COUNT(*) AS total, AVG(rating) AS avg_rating FROM feedbacks').first();
        const fbDist = await env.DB.prepare('SELECT rating, COUNT(*) AS c FROM feedbacks GROUP BY rating').all();

        const breakdown = { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 };
        for (const r of fbDist.results || []) {
          const k = Math.max(1, Math.min(5, Number(r.rating) || 5));
          breakdown[k] = Number(r.c) || 0;
        }

        return jsonRes({
          ok: true,
          visits: parseInt(visitRow?.value || '0', 10) || 0,
          exhibitsCount: exRow?.c ?? 0,
          stationsCount: stRow?.c ?? 0,
          d1MediaCount: mediaRow?.c ?? 0,
          d1MediaBytes: Number(mediaRow?.bytes || 0),
          feedbackTotal: fbStats?.total ?? 0,
          feedbackAvg: fbStats?.avg_rating ? Number(Number(fbStats.avg_rating).toFixed(1)) : 5,
          ratingBreakdown: breakdown,
        });
      }

      // 4c. Quản lý kho Media D1
      if (request.method === 'GET' && path === '/api/admin/media') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1.' }, 500);
        await ensureCoreTables(env.DB);
        const res = await env.DB.prepare(
          'SELECT id, file_name, content_type, total_size, chunk_count, created_at FROM media_files ORDER BY created_at DESC LIMIT 120'
        ).all();
        return jsonRes({ ok: true, items: res.results || [] });
      }

      const mediaDelMatch = path.match(/^\/api\/admin\/media\/([^/]+)$/);
      if (request.method === 'DELETE' && mediaDelMatch) {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1.' }, 500);
        await ensureCoreTables(env.DB);
        const fileId = decodeURIComponent(mediaDelMatch[1]).replace(/[^a-zA-Z0-9._-]/g, '');
        await env.DB.batch([
          env.DB.prepare('DELETE FROM media_chunks WHERE file_id = ?').bind(fileId),
          env.DB.prepare('DELETE FROM media_files WHERE id = ?').bind(fileId),
        ]);
        return jsonRes({ ok: true });
      }

      // 4d. Xuất Backup toàn bộ dữ liệu
      if (request.method === 'GET' && path === '/api/admin/backup') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1.' }, 500);
        await ensureCoreTables(env.DB);
        const [ex, st, set, fb] = await Promise.all([
          env.DB.prepare('SELECT * FROM exhibits ORDER BY id ASC').all(),
          env.DB.prepare('SELECT * FROM tour_stations ORDER BY sort_order ASC').all(),
          env.DB.prepare('SELECT * FROM settings').all(),
          env.DB.prepare('SELECT * FROM feedbacks ORDER BY id DESC').all(),
        ]);
        return jsonRes({
          ok: true,
          exportedAt: new Date().toISOString(),
          exhibits: ex.results || [],
          tourStations: st.results || [],
          settings: set.results || [],
          feedbacks: fb.results || [],
        });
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

        if (force) {
          stmts.push(env.DB.prepare(`DELETE FROM tour_stations`));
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

      // 6. Cập nhật hoặc tự chèn Khung tranh / Lồng kính (UPSERT)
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

      // 7. Thêm / Cập nhật / Xóa Chặng Hướng dẫn viên
      if (request.method === 'POST' && path === '/api/admin/stations') {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (DB).' }, 500);
        await ensureCoreTables(env.DB);
        const b = await request.json().catch(() => ({}));
        const maxRow = await env.DB.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM tour_stations').first();
        const nextOrder = (maxRow?.m ?? 0) + 1;
        const stId = String(b.id || `st_${Date.now()}`).slice(0, 60);
        const exIdxVal = (b.exhibitIdx === null || b.exhibitIdx === '' || b.exhibitIdx === undefined) ? null : parseInt(b.exhibitIdx, 10);

        await env.DB.prepare(
          `INSERT INTO tour_stations (sort_order, id, title, exhibit_idx, waypoints_json, face_json, speech, audio_url)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          nextOrder, stId, b.title || `Chặng tham quan ${nextOrder}`,
          Number.isNaN(exIdxVal) ? null : exIdxVal,
          JSON.stringify(b.waypoints || [[0, 15.8]]),
          JSON.stringify(b.face || [0, 18.2]),
          b.speech || '', b.audioUrl || ''
        ).run();

        return jsonRes({ ok: true, sortOrder: nextOrder, id: stId });
      }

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

      if (request.method === 'DELETE' && stMatch) {
        if (!env.DB) return jsonRes({ ok: false, error: 'Chưa gắn Database D1 (DB).' }, 500);
        await ensureCoreTables(env.DB);
        const sortOrder = parseInt(stMatch[1], 10);
        await env.DB.prepare('DELETE FROM tour_stations WHERE sort_order = ?').bind(sortOrder).run();
        const rest = await env.DB.prepare('SELECT * FROM tour_stations ORDER BY sort_order ASC').all();
        const rows = rest.results || [];
        if (rows.length > 0) {
          const stmts = [env.DB.prepare('DELETE FROM tour_stations')];
          rows.forEach((r, idx) => {
            stmts.push(
              env.DB.prepare(
                `INSERT INTO tour_stations (sort_order, id, title, exhibit_idx, waypoints_json, face_json, speech, audio_url, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
              ).bind(idx + 1, r.id, r.title, r.exhibit_idx, r.waypoints_json, r.face_json, r.speech, r.audio_url, r.updated_at)
            );
          });
          await env.DB.batch(stmts);
        }
        return jsonRes({ ok: true, remaining: rows.length });
      }

      // 8. Cập nhật Cài đặt (Nhạc nền + Tên HDV + Nội dung Bảng Biển & Lồng kính 3D)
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
        if (b.boards_json !== undefined) {
          stmts.push(env.DB.prepare(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('boards_json', ?, CURRENT_TIMESTAMP)`).bind(String(b.boards_json)));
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

      // 9. Upload Ảnh / File Ghi âm / Nhạc nền (Hỗ trợ cả sb_secret_... lẫn eyJ..., tự fallback D1)
      if (request.method === 'POST' && path === '/api/admin/upload') {
        const form = await request.formData();
        const file = form.get('file');
        const folderRaw = String(form.get('folder') || 'misc').replace(/[^a-zA-Z0-9_-]/g, '') || 'misc';

        if (!file || typeof file === 'string') return jsonRes({ ok: false, error: 'Không tìm thấy file tải lên.' }, 400);
        if (file.size > MAX_UPLOAD_BYTES) return jsonRes({ ok: false, error: 'File vượt quá giới hạn 30MB.' }, 400);

        const origName = file.name || 'file';
        const extMatch = origName.match(/\.([a-zA-Z0-9]+)$/);
        const ext = extMatch ? extMatch[1].toLowerCase() : 'bin';
        const contentType = inferContentType(ext, file.type);
        const fileBuf = await file.arrayBuffer();

        // Thử upload lên Supabase nếu đã cấu hình URL + Secret Key
        const { baseUrl, secretKey, bucket } = getSupabaseConfig(env);
        let supabaseFailReason = '';
        if (baseUrl && secretKey) {
          try {
            const rand = crypto.randomUUID().slice(0, 8);
            const objectPath = `${folderRaw}/${Date.now()}-${rand}.${ext}`;
            const uploadUrl = `${baseUrl}/storage/v1/object/${bucket}/${objectPath}`;
            const sbRes = await fetch(uploadUrl, {
              method: 'POST',
              headers: buildSupabaseHeaders(secretKey, { 'Content-Type': contentType, 'x-upsert': 'true' }),
              body: fileBuf,
            });
            if (sbRes.ok) {
              const proxyUrl = `${url.origin}/api/media/${objectPath}`;
              return jsonRes({ ok: true, url: proxyUrl, proxyUrl, storage: 'supabase', fileName: origName, contentType });
            }
            supabaseFailReason = `Supabase HTTP ${sbRes.status}`;
          } catch (e) {
            supabaseFailReason = e.message;
          }
        }

        // Dự phòng: Lưu trực tiếp vào Cloudflare D1 (tối đa 15MB/file)
        if (!env.DB) {
          return jsonRes({ ok: false, error: `Upload Supabase thất bại (${supabaseFailReason || 'chưa cấu hình'}) và chưa gắn D1.` }, 500);
        }
        if (fileBuf.byteLength > MAX_D1_UPLOAD_BYTES) {
          return jsonRes({ ok: false, error: `File >15MB cho D1 (${supabaseFailReason || 'Supabase không khả dụng'}). Vui lòng nén nhỏ dưới 15MB.` }, 400);
        }

        const fileId = `${folderRaw}-${Date.now()}-${crypto.randomUUID().slice(0, 8)}.${ext}`;
        await saveMediaToD1(env.DB, fileId, origName, contentType, new Uint8Array(fileBuf));
        const d1Url = `${url.origin}/api/media/d1/${fileId}`;

        return jsonRes({
          ok: true,
          url: d1Url,
          proxyUrl: d1Url,
          storage: 'd1',
          fallbackNote: supabaseFailReason || undefined,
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
