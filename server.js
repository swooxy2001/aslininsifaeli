const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const path = require('path');
const rateLimit = require('express-rate-limit');
const { pool, initDB } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

// Güvenlik başlıkları
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// View engine
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Body parser
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Session
app.use(session({
  secret: process.env.SESSION_SECRET || 'aslininsifaeli-gizli-anahtar-2026',
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 24 * 60 * 60 * 1000,
    secure: !!process.env.DATABASE_URL,
    httpOnly: true,
    sameSite: 'lax'
  }
}));

// Rate limiting - iletişim formu
const mesajLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { hata: 'Çok fazla istek gönderdiniz. Lütfen 15 dakika bekleyin.' }
});

// Statik dosyalar
app.use(express.static(path.join(__dirname, 'public')));

// ===== AUTH =====

function requireAdmin(req, res, next) {
  if (!req.session.adminId) {
    return res.redirect('/giris');
  }
  next();
}

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const { rows } = await pool.query('SELECT * FROM admins WHERE email = $1', [email]);
    const admin = rows[0];
    if (!admin || !bcrypt.compareSync(password, admin.password)) {
      return res.redirect('/giris?hata=1');
    }
    req.session.adminId = admin.id;
    req.session.adminName = admin.name;
    res.redirect(303, '/admin');
  } catch (err) {
    console.error(err);
    res.redirect('/giris?hata=1');
  }
});

app.post('/api/kayit', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res.redirect('/kayit?hata=1');
    }
    const { rows } = await pool.query('SELECT id FROM admins WHERE email = $1', [email]);
    if (rows.length > 0) {
      return res.redirect('/kayit?hata=2');
    }
    const hash = bcrypt.hashSync(password, 10);
    await pool.query('INSERT INTO admins (email, password, name) VALUES ($1, $2, $3)', [email, hash, name]);
    res.redirect('/giris?kayit=1');
  } catch (err) {
    console.error(err);
    res.redirect('/kayit?hata=1');
  }
});

app.get('/api/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/giris');
});

// ===== MESAJLAR (API) =====

app.post('/api/mesaj', mesajLimiter, async (req, res) => {
  try {
    const { name, email, subject, message } = req.body;
    if (!name || !email || !message) {
      return res.redirect('/?hata=1');
    }
    await pool.query(
      'INSERT INTO messages (name, email, subject, message) VALUES ($1, $2, $3, $4)',
      [name.trim(), email.trim(), (subject || '').trim(), message.trim()]
    );
    res.redirect('/?tesekkur=1');
  } catch (err) {
    console.error(err);
    res.redirect('/?hata=1');
  }
});

app.get('/api/mesajlar', requireAdmin, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT * FROM messages ORDER BY created_at DESC');
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.json([]);
  }
});

app.post('/api/mesaj/:id/kabul', requireAdmin, async (req, res) => {
  try {
    await pool.query("UPDATE messages SET status = 'accepted' WHERE id = $1", [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false });
  }
});

app.post('/api/mesaj/:id/cevapla', requireAdmin, async (req, res) => {
  try {
    const { reply } = req.body;
    await pool.query("UPDATE messages SET status = 'replied', reply = $1 WHERE id = $2", [reply, req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false });
  }
});

app.post('/api/mesaj/:id/sil', requireAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM messages WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false });
  }
});

// ===== SAYFALAR =====

app.get('/giris', (req, res) => {
  if (req.session.adminId) return res.redirect('/admin');
  res.render('giris', { hata: req.query.hata ? 'E-posta veya şifre hatalı.' : null, kayit: req.query.kayit ? 'Kayıt başarılı! Şimdi giriş yapabilirsiniz.' : null });
});

app.get('/kayit', (req, res) => {
  if (req.session.adminId) return res.redirect('/admin');
  const hataMsg = { '1': 'Lütfen tüm alanları doldurun.', '2': 'Bu e-posta zaten kayıtlı.' };
  res.render('kayit', { hata: req.query.hata ? (hataMsg[req.query.hata] || 'Bir hata oluştu.') : null });
});

app.get('/admin', requireAdmin, (req, res) => {
  res.render('admin');
});

// ===== BAŞLAT =====

initDB().then(() => {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Site çalışıyor: http://localhost:${PORT}`);
  });
}).catch(err => {
  console.error('Veritabanı hatası:', err);
  process.exit(1);
});