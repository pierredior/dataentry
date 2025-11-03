// middleware/auth.js

/**
 * Middleware untuk memastikan pengguna sudah login.
 * Jika belum, akan diarahkan ke halaman login.
 */
function requireAuth(req, res, next) {
  if (!req.session.userId) {
    req.flash('error', 'Anda harus login terlebih dahulu');
    return res.redirect('/auth/login');
  }
  next();
}

/**
 * Middleware factory untuk memastikan pengguna sudah login DAN memiliki peran (role) tertentu.
 *
 * @param {string|string[]} roles - Satu peran (string) atau beberapa peran (array) yang diizinkan.
 * @returns {function} Middleware function.
 */
function requireRole(roles) {
  // Pastikan 'allowedRoles' selalu berupa array agar logic-nya konsisten
  const allowedRoles = Array.isArray(roles) ? roles : [roles];

  return (req, res, next) => {
    // 1. Cek apakah pengguna sudah login
    //    Ini adalah gabungan dari requireAuth
    if (!req.session.userId) {
      // Perbaikan typo: 'terlehih' -> 'terlebih'
      req.flash('error', 'Anda harus login terlebih dahulu');
      return res.redirect('/auth/login');
    }

    // 2. Cek apakah peran pengguna ada di dalam daftar peran yang diizinkan
    if (!allowedRoles.includes(req.session.userRole)) {
      req.flash('error', 'Akses ditolak. Anda tidak memiliki izin yang cukup.');
      // Arahkan ke halaman yang lebih sesuai (misal: dashboard),
      // karena pengguna sudah login tapi perannya salah.
      // Jangan arahkan kembali ke login.
      return res.redirect('/dashboard'); // Atau '/' (halaman utama)
    }

    // 3. Jika lolos semua pengecekan, lanjutkan ke request berikutnya
    next();
  };
}

module.exports = { requireAuth, requireRole };