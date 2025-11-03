// routes/auth.js
const express = require('express');
const router = express.Router();
const { body, validationResult } = require('express-validator');
const bcrypt = require('bcryptjs');
const pool = require('../config/database');
const flash = require('connect-flash');

/**
 * @route   GET /auth/login
 * @desc    Menampilkan halaman login
 * @access  Public
 */
router.get('/login', (req, res) => {
  // Render halaman login dan kirimkan flash messages (jika ada)
  res.render('auth/login', {
    title: 'Login',
    messages: req.flash(),
  });
});

// --- Aturan Validasi untuk Login ---
// Diekstrak ke variabel agar route handler lebih bersih
const loginValidationRules = [
  body('email', 'Email tidak valid').isEmail(),
  body('password', 'Password wajib diisi').notEmpty(),
];

/**
 * @route   POST /auth/login
 * @desc    Memproses data login pengguna
 * @access  Public
 */
router.post('/login', loginValidationRules, async (req, res) => {
  // 1. Cek hasil validasi
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    // Jika ada error, kirim pesan error pertama via flash
    req.flash('error', errors.array()[0].msg);
    return res.redirect('/auth/login');
  }

  const { email, password } = req.body;

  try {
    // 2. Cari pengguna berdasarkan email
    // Menggunakan SELECT spesifik lebih baik daripada SELECT *
    const [rows] = await pool.execute(
      'SELECT id, name, email, password, role, is_approved FROM users WHERE email = ?',
      [email]
    );

    const user = rows[0];

    // 3. Cek jika pengguna tidak ditemukan
    if (!user) {
      req.flash('error', 'Email atau password salah');
      return res.redirect('/auth/login');
    }

    // 4. Bandingkan password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      // Gunakan pesan error yang sama untuk alasan keamanan
      // (mencegah penyerang tahu apakah email-nya yang salah atau password-nya)
      req.flash('error', 'Email atau password salah');
      return res.redirect('/auth/login');
    }

    // 5. Cek status approval (setelah password cocok)
    if (!user.is_approved) {
      req.flash('error', 'Akun Anda belum disetujui oleh admin');
      return res.redirect('/auth/login');
    }

    // 6. Buat session jika semua berhasil
    req.session.userId = user.id;
    req.session.userRole = user.role;
    req.session.userName = user.name;

    // 7. Arahkan pengguna berdasarkan peran (role)
    // Menggunakan switch-case lebih rapi jika ada banyak role
    switch (user.role) {
      case 'ADMIN':
        return res.redirect('/admin/dashboard');
      case 'DOSEN':
        return res.redirect('/dosen/dashboard');
      case 'MAHASISWA':
        return res.redirect('/mahasiswa/dashboard');
      default:
        // Fallback jika role tidak terdefinisi
        return res.redirect('/dashboard'); // atau '/'
    }
  } catch (err) {
    // 8. Tangani error server (DB error, etc.)
    console.error('Server error saat login:', err);
    req.flash('error', 'Terjadi kesalahan pada server');
    res.redirect('/auth/login');
  }
});

/**
 * @route   GET /auth/logout
 * @desc    Logout pengguna (menghapus session)
 * @access  Private (Hanya untuk yang sudah login)
 */
router.get('/logout', (req, res, next) => {
  req.session.destroy((err) => {
    if (err) {
      // Jika ada error saat menghapus session
      console.error('Gagal menghapus session:', err);
      // 'next(err)' akan meneruskan ke error handler utama Express
      return next(err);
    }

    // Hapus cookie session dari browser untuk memastikan
    // 'connect.sid' adalah nama default, ganti jika Anda mengkonfigurasinya
    res.clearCookie('connect.sid');

    // Arahkan kembali ke halaman login
    res.redirect('/auth/login');
  });
});

module.exports = router;