/**
 * ============================================================================
 * SHARED HELPER — FIREBASE ADMIN SDK UNTUK VERCEL SERVERLESS FUNCTIONS
 * ============================================================================
 * Konfigurasi:
 *   Tambahkan 1 Environment Variable di Vercel Dashboard:
 *     Name : FIREBASE_SERVICE_ACCOUNT_JSON
 *     Value: (Tempel seluruh isi file JSON Service Account dari Firebase Console)
 *
 * JANGAN PERNAH menyimpan file JSON Service Account di repositori GitHub!
 * ============================================================================
 */

const admin = require('firebase-admin');

const ALLOWED_ORIGINS = [
  'https://absensi-cmn-v1.vercel.app',
  'https://aplikasi-absen-capten-v1.web.app',
  'https://aplikasi-absen-capten-v1.firebaseapp.com',
  'http://localhost:8080',
  'http://127.0.0.1:8080',
  'http://localhost:3000'
];

// Rate limiter dasar per IP (20 percobaan / 5 menit per instance serverless)
const attemptMap = new Map();
const RATE_WINDOW_MS = 5 * 60 * 1000;
const MAX_ATTEMPTS = 20;

function getFirebaseAdmin() {
  if (!admin.apps.length) {
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
    if (!raw || !raw.trim()) {
      throw new Error('Environment Variable FIREBASE_SERVICE_ACCOUNT_JSON belum diisi di Vercel.');
    }

    let jsonText = raw.trim();
    // Mendukung format JSON langsung maupun Base64
    if (!jsonText.startsWith('{')) {
      jsonText = Buffer.from(jsonText, 'base64').toString('utf8');
    }

    const serviceAccount = JSON.parse(jsonText);
    if (serviceAccount.private_key && typeof serviceAccount.private_key === 'string') {
      serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, '\n');
    }

    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }

  return {
    admin,
    db: admin.firestore(),
    auth: admin.auth()
  };
}

function isOriginAllowed(origin) {
  if (!origin) return false;
  if (ALLOWED_ORIGINS.includes(origin)) return true;
  // Izinkan URL preview deployment Vercel untuk proyek absensi-cmn-v1
  if (/^https:\/\/absensi-cmn-v1-[a-z0-9-]+\.vercel\.app$/i.test(origin)) return true;
  return false;
}

function applyCors(req, res) {
  const origin = String(req.headers.origin || '').trim();
  if (isOriginAllowed(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Cache-Control', 'no-store');

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return true;
  }
  return false;
}

function checkRateLimit(req) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown')
    .split(',')[0]
    .trim();
  const now = Date.now();
  const entry = attemptMap.get(ip);
  if (!entry || now > entry.resetAt) {
    attemptMap.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return true;
  }
  if (entry.count >= MAX_ATTEMPTS) return false;
  entry.count += 1;
  return true;
}

function parseJsonBody(req) {
  if (!req.body) return {};
  if (typeof req.body === 'object') return req.body;
  try {
    return JSON.parse(req.body);
  } catch (e) {
    return {};
  }
}

function normalizeRole(roleRaw) {
  const r = String(roleRaw || 'Karyawan').trim();
  if (r.toLowerCase() === 'superadmin') return 'SuperAdmin';
  if (r.toLowerCase() === 'admin') return 'Admin';
  return 'Karyawan';
}

function sanitizeUserProfile(docId, data, includeOwnPin) {
  const profile = {
    idUser: String(data.ID_User || data.idUser || docId || ''),
    nama: String(data.Nama_Lengkap || data.Nama || data.nama || ''),
    jabatan: String(data.Jabatan || data.jabatan || ''),
    role: normalizeRole(data.Role || data.role),
    username: String(data.Username || data.username || ''),
    siteId: String(data.ID_Site_Default || data.siteId || ''),
    foto: String(data.Foto_Profil_URL || data.foto || ''),
    deviceId: String(data.Device_ID || data.deviceId || '')
  };
  if (includeOwnPin) {
    profile.pin = String(data.PIN == null ? (data.pin == null ? '' : data.pin) : data.PIN);
  }
  return profile;
}

/**
 * Hanya mengambil field konfigurasi publik yang aman untuk halaman login & Karyawan
 * (MEMBUANG WA_Device_ID, Auto_Backup_Folder_Id, Auto_Backup_Folder_Url, dll.).
 */
function extractPublicSettings(raw) {
  const s = raw || {};
  const allowedKeys = [
    'Jam_Masuk_WITA',
    'Jam_Pulang_WITA',
    'Jam_Masuk_Siang_WITA',
    'Jam_Pulang_Siang_WITA',
    'Jam_Masuk_Malam_WITA',
    'Jam_Pulang_Malam_WITA',
    'Toleransi_Menit',
    'Toleransi_Masuk_Menit',
    'Toleransi_Pulang_Menit',
    'Tunjangan_Harian_Rp',
    'Tarif_Lembur_Per_Jam_Rp',
    'WA_Admin_Number',
    'Link_Slip_Gaji',
    'Link_WhatsApp',
    'Admin_WA_List',
    'Nama_Perusahaan',
    'Kop_Perusahaan_Url',
    'Alamat_Perusahaan',
    'Print_Sign_Title_1',
    'Print_Sign_Title_2',
    'Login_Config_JSON',
    'App_Theme_JSON',
    'Theme_Config_JSON',
    'Admin_Permissions_JSON'
  ];
  const out = {};
  allowedKeys.forEach((k) => {
    if (s[k] !== undefined) out[k] = s[k];
  });
  return out;
}

module.exports = {
  getFirebaseAdmin,
  applyCors,
  checkRateLimit,
  parseJsonBody,
  normalizeRole,
  sanitizeUserProfile,
  extractPublicSettings
};
