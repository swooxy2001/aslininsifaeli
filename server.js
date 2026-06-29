const bcrypt = require('bcrypt');
const path = require('path');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
  secret: process.env.SESSION_SECRET || 'aslininsifaeli-gizli-anahtar-2026',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000, httpOnly: true, sameSite: 'lax' }
}));

app.use(express.static(path.join(__dirname, 'public')));

function requireAdmin(req, res, next) {
  if (!req.session.adminId) return res.redirect('/giris');
  next();
}

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  const admin = db.prepare('SELECT * FROM admins WHERE email = ?').get(email);
  if (!admin || !bcrypt.compareSync(password, admin.password)) {
    return res.redirect('/giris?hata=1');
  }
  req.session.adminId = admin.id;
  req.session.adminName = admin.name;
  res.redirect(303, '/admin');
});

app.post('/api/kayit', (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.redirect('/kayit?hata=1');
  const existing = db.prepare('SELECT id FROM admins WHERE email = ?').get(email);
  if (existing) return res.redirect('/kayit?hata=2');
  const hash = bcrypt.hashSync(password, 10);
  db.prepare('INSERT INTO admins (email, password, name) VALUES (?, ?, ?)').run(email, hash, name);
  res.redirect('/giris?kayit=1');
});

app.get('/api/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/giris');
});

app.post('/api/mesaj', (req, res) => {
  const { name, email, subject, message } = req.body;
  if (!name || !email || !message) return res.redirect('/?hata=1');
  db.prepare('INSERT INTO messages (name, email, subject, message) VALUES (?, ?, ?, ?)').run(
    name.trim(), email.trim(), (subject || '').trim(), message.trim()
  );
  res.redirect('/?tesekkur=1');
});

app.get('/api/mesajlar', requireAdmin, (req, res) => {
  const messages = db.prepare('SELECT * FROM messages ORDER BY created_at DESC').all();
  res.json(messages);
});

app.post('/api/mesaj/:id/kabul', requireAdmin, (req, res) => {
  db.prepare("UPDATE messages SET status = 'accepted' WHERE id = ?").run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/mesaj/:id/cevapla', requireAdmin, (req, res) => {
  const { reply } = req.body;
  db.prepare("UPDATE messages SET status = 'replied', reply = ? WHERE id = ?").run(reply, req.params.id);
  res.json({ ok: true });
});

app.post('/api/mesaj/:id/sil', requireAdmin, (req, res) => {
  db.prepare("DELETE FROM messages WHERE id = ?").run(req.params.id);
  res.json({ ok: true });
});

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

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Site çalışıyor: http://localhost:${PORT}`);
});
