const bcrypt = require('bcryptjs');
const {
  getFirebaseAdmin,
  applyCors,
  checkRateLimit,
  parseJsonBody,
  normalizeRole,
  sanitizeUserProfile
} = require('./_firebaseAdmin');

module.exports = async function handler(req, res) {
  if (applyCors(req, res)) return;
  if (req.method !== 'POST') {
    return res.status(405).json({ success: false, message: 'Method tidak diizinkan.' });
  }
  if (!checkRateLimit(req)) {
    return res.status(429).json({
      success: false,
      message: 'Terlalu banyak percobaan login. Silakan tunggu 5 menit lalu coba lagi.'
    });
  }

  try {
    const { db, auth } = getFirebaseAdmin();
    const body = parseJsonBody(req);
    const inputUser = String(body.username || '').toLowerCase().trim();
    const inputPass = String(body.password || '').trim();

    if (!inputUser || !inputPass) {
      return res.status(400).json({ success: false, message: 'Username dan Password wajib diisi.' });
    }

    const usersCol = db.collection('users');
    const adminSnap = await usersCol.where('Role', 'in', ['Admin', 'SuperAdmin']).get();

    let matchedDoc = null;
    adminSnap.forEach((d) => {
      if (matchedDoc) return;
      const u = d.data();
      const un = String(u.Username || u.username || u.user || '').toLowerCase().trim();
      const uid = String(u.ID_User || d.id || '').toLowerCase().trim();
      const uEmail = String(u.Email || u.email || '').toLowerCase().trim();
      if (un === inputUser || uid === inputUser || uEmail === inputUser) {
        matchedDoc = d;
      }
    });

    if (!matchedDoc) {
      return res.status(401).json({ success: false, message: 'Username atau Password Admin tidak valid.' });
    }

    const u = matchedDoc.data();
    const status = String(u.Status_Aktif || u.status_aktif || 'Aktif').toLowerCase();
    if (status !== 'aktif') {
      return res.status(403).json({ success: false, message: 'Akun admin sedang nonaktif.' });
    }

    let passwordValid = false;
    if (u.Password_Hash && typeof u.Password_Hash === 'string') {
      passwordValid = await bcrypt.compare(inputPass, u.Password_Hash);
    } else if (u.Password != null && String(u.Password).trim() !== '') {
      // Transisi mulus akun lama: verifikasi dilakukan DI SERVER, lalu otomatis tambah Password_Hash
      passwordValid = String(u.Password).trim() === inputPass;
      if (passwordValid) {
        const newHash = await bcrypt.hash(inputPass, 10);
        await matchedDoc.ref.update({ Password_Hash: newHash });
      }
    }

    if (!passwordValid) {
      return res.status(401).json({ success: false, message: 'Username atau Password Admin tidak valid.' });
    }

    const userId = String(u.ID_User || matchedDoc.id);
    const userRole = normalizeRole(u.Role || u.role);

    const customToken = await auth.createCustomToken(userId, {
      role: userRole,
      idUser: userId
    });

    return res.status(200).json({
      success: true,
      customToken,
      user: sanitizeUserProfile(matchedDoc.id, u, false)
    });
  } catch (err) {
    console.error('loginAdmin error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan server saat login Admin. Periksa konfigurasi FIREBASE_SERVICE_ACCOUNT_JSON di Vercel.'
    });
  }
};
