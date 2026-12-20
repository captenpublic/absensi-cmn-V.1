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
    const rawPin = String(body.pin || '').trim();
    const clientDev = String(body.deviceId || '').trim();

    if (!rawPin || rawPin.length < 4 || rawPin.length > 12) {
      return res.status(400).json({ success: false, message: 'Format PIN tidak valid.' });
    }

    const normInputPin = (/^\d+$/.test(rawPin) && rawPin.length < 6)
      ? rawPin.padStart(6, '0')
      : rawPin;

    const usersCol = db.collection('users');
    const candidateValues = Array.from(new Set([
      rawPin,
      normInputPin,
      ...(/^\d+$/.test(rawPin) ? [Number(rawPin)] : [])
    ]));

    let matchedDoc = null;
    const isAktifStatus = (data) => {
      const st = String(data.Status_Aktif || data.status_aktif || data.status || 'Aktif').trim().toLowerCase();
      return st === 'aktif';
    };

    for (const val of candidateValues) {
      const q1 = await usersCol.where('PIN', '==', val).limit(5).get();
      q1.forEach((d) => {
        if (!matchedDoc && isAktifStatus(d.data())) {
          matchedDoc = d;
        }
      });
      if (matchedDoc) break;

      const q2 = await usersCol.where('pin', '==', val).limit(5).get();
      q2.forEach((d) => {
        if (!matchedDoc && isAktifStatus(d.data())) {
          matchedDoc = d;
        }
      });
      if (matchedDoc) break;
    }

    // Fallback aman DI SERVER (tidak dikirim ke browser) jika data lama di Firestore
    // memiliki spasi tersembunyi, nama field berbeda (Pin / PIN_Akses), atau format 0 di depan
    if (!matchedDoc) {
      const allSnap = await usersCol.get();
      allSnap.forEach((d) => {
        if (matchedDoc) return;
        const data = d.data();
        if (!isAktifStatus(data)) return;
        const rawStored = data.PIN != null ? data.PIN
          : (data.pin != null ? data.pin
          : (data.Pin != null ? data.Pin : (data.PIN_Akses != null ? data.PIN_Akses : '')));
        const p = String(rawStored).trim();
        const np = (/^\d+$/.test(p) && p.length < 6) ? p.padStart(6, '0') : p;
        if (p === rawPin || np === normInputPin) {
          matchedDoc = d;
        }
      });
    }

    if (!matchedDoc) {
      return res.status(401).json({
        success: false,
        message: 'PIN 6 digit tidak terdaftar atau akun sedang nonaktif.'
      });
    }

    const u = matchedDoc.data();
    const userId = String(u.ID_User || matchedDoc.id);
    const userRole = normalizeRole(u.Role || u.role);
    const userDev = String(u.Device_ID || u.device_id || u.deviceId || '').trim();

    if (userRole === 'Karyawan' && clientDev) {
      const devSnap = await usersCol.where('Device_ID', '==', clientDev).limit(3).get();
      let boundToOther = false;
      devSnap.forEach((d) => {
        const otherId = String(d.data().ID_User || d.id);
        const otherSt = String(d.data().Status_Aktif || 'Aktif').toLowerCase();
        if (otherId !== userId && otherSt === 'aktif') {
          boundToOther = true;
        }
      });

      if (boundToOther) {
        return res.status(403).json({
          success: false,
          isLocked: true,
          message: 'Akses Ditolak! HP ini sudah terikat dengan akun karyawan lain. Titip absen di HP yang sama dilarang!'
        });
      }

      if (userDev && userDev !== clientDev) {
        return res.status(403).json({
          success: false,
          isLocked: true,
          message: 'Akses Ditolak! Akun Anda sudah terkunci di HP pribadi Anda sebelumnya. Hubungi Admin jika Anda berganti perangkat.'
        });
      }

      if (!userDev) {
        await matchedDoc.ref.update({ Device_ID: clientDev });
        u.Device_ID = clientDev;
      }
    }

    const customToken = await auth.createCustomToken(userId, {
      role: userRole,
      idUser: userId
    });

    return res.status(200).json({
      success: true,
      customToken,
      user: sanitizeUserProfile(matchedDoc.id, u, true)
    });
  } catch (err) {
    console.error('loginWithPin error:', err);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan server saat login PIN. Periksa konfigurasi FIREBASE_SERVICE_ACCOUNT_JSON di Vercel.'
    });
  }
};
