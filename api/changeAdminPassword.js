const bcrypt = require('bcryptjs');
const {
  getFirebaseAdmin,
  applyCors,
  parseJsonBody
} = require('./_firebaseAdmin');

module.exports = async function handler(req, res) {
  if (applyCors(req, res)) return;
  if (req.method !== 'POST') {
    return res.status(405).json({ success: false, message: 'Method tidak diizinkan.' });
  }

  try {
    const { admin, db, auth } = getFirebaseAdmin();
    const authHeader = String(req.headers.authorization || '');
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ success: false, message: 'Sesi autentikasi tidak ditemukan.' });
    }

    const idToken = authHeader.slice(7).trim();
    const decoded = await auth.verifyIdToken(idToken);
    const idUser = String(decoded.idUser || decoded.uid || '');

    const body = parseJsonBody(req);
    const oldPassword = String(body.oldPassword || '').trim();
    const newPassword = String(body.newPassword || '').trim();

    if (!oldPassword || newPassword.length < 6) {
      return res.status(400).json({ success: false, message: 'Password baru minimal 6 karakter.' });
    }

    const userRef = db.collection('users').doc(idUser);
    const snap = await userRef.get();
    if (!snap.exists) {
      return res.status(404).json({ success: false, message: 'User tidak ditemukan.' });
    }

    const u = snap.data();
    let oldMatch = false;
    if (u.Password_Hash) {
      oldMatch = await bcrypt.compare(oldPassword, u.Password_Hash);
    } else if (u.Password != null) {
      oldMatch = String(u.Password) === oldPassword;
    }

    if (!oldMatch) {
      return res.status(400).json({ success: false, message: 'Password lama Anda tidak cocok!' });
    }

    const hashed = await bcrypt.hash(newPassword, 10);
    await userRef.update({
      Password_Hash: hashed,
      Password: admin.firestore.FieldValue.delete()
    });

    return res.status(200).json({
      success: true,
      message: 'Password berhasil diperbarui dengan enkripsi aman!'
    });
  } catch (err) {
    console.error('changeAdminPassword error:', err);
    return res.status(401).json({ success: false, message: 'Sesi tidak valid atau kadaluarsa.' });
  }
};
