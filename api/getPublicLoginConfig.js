const {
  getFirebaseAdmin,
  applyCors,
  extractPublicSettings
} = require('./_firebaseAdmin');

/**
 * Mengambil konfigurasi operasional & tampilan layar login PUBLIK saja dari
 * `settings/app_config` (di sisi server), sehingga WA_Device_ID dan
 * Auto_Backup_Folder_Id TIDAK PERNAH terkirim ke browser sebelum login atau
 * ke browser Karyawan — tanpa perlu membuat koleksi/dokumen baru di Firestore!
 */
module.exports = async function handler(req, res) {
  if (applyCors(req, res)) return;
  if (req.method !== 'GET') {
    return res.status(405).json({ success: false, message: 'Method tidak diizinkan.' });
  }

  try {
    const { db } = getFirebaseAdmin();
    const snap = await db.collection('settings').doc('app_config').get();
    const raw = snap.exists ? snap.data() : {};
    const config = extractPublicSettings(raw);

    return res.status(200).json({
      success: true,
      config
    });
  } catch (err) {
    console.error('getPublicLoginConfig error:', err);
    return res.status(500).json({
      success: false,
      message: 'Gagal memuat konfigurasi publik.'
    });
  }
};
