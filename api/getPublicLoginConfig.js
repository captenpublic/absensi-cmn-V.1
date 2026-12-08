const {
  getFirebaseAdmin,
  applyCors,
  extractPublicSettings
} = require('./_firebaseAdmin');

// Cache ringan 60 detik di memori server untuk menghemat kuota Firestore Spark
let cachedConfig = null;
let cachedAt = 0;
const CACHE_TTL_MS = 60 * 1000;

function stripHeavyLoginConfig(cfg) {
  const out = Object.assign({}, cfg || {});
  delete out.Login_Config_JSON;
  return out;
}

/**
 * Mengambil konfigurasi operasional & tampilan layar login PUBLIK saja dari
 * `settings/app_config` (di sisi server), sehingga WA_Device_ID dan
 * Auto_Backup_Folder_Id TIDAK PERNAH terkirim ke browser sebelum login atau
 * ke browser Karyawan — tanpa perlu membuat koleksi/dokumen baru di Firestore!
 *
 * Query `?lite=1`: menghilangkan `Login_Config_JSON` (berisi background foto Base64
 * layar login yang berukuran ratusan KB) agar proses masuk Portal Karyawan super cepat.
 */
module.exports = async function handler(req, res) {
  if (applyCors(req, res)) return;
  if (req.method !== 'GET') {
    return res.status(405).json({ success: false, message: 'Method tidak diizinkan.' });
  }

  const isLite = (req.query && String(req.query.lite) === '1')
    || String(req.url || '').includes('lite=1');

  try {
    const now = Date.now();
    if (cachedConfig && (now - cachedAt) < CACHE_TTL_MS) {
      res.setHeader('Cache-Control', 'public, s-maxage=60, stale-while-revalidate=120');
      return res.status(200).json({
        success: true,
        cached: true,
        config: isLite ? stripHeavyLoginConfig(cachedConfig) : cachedConfig
      });
    }

    const { db } = getFirebaseAdmin();
    const snap = await db.collection('settings').doc('app_config').get();
    const raw = snap.exists ? snap.data() : {};
    const config = extractPublicSettings(raw);

    cachedConfig = config;
    cachedAt = now;

    res.setHeader('Cache-Control', 'public, s-maxage=60, stale-while-revalidate=120');
    return res.status(200).json({
      success: true,
      config: isLite ? stripHeavyLoginConfig(config) : config
    });
  } catch (err) {
    console.error('getPublicLoginConfig error:', err);
    if (cachedConfig) {
      return res.status(200).json({
        success: true,
        cached: true,
        config: isLite ? stripHeavyLoginConfig(cachedConfig) : cachedConfig
      });
    }
    return res.status(500).json({
      success: false,
      message: 'Gagal memuat konfigurasi publik.'
    });
  }
};
