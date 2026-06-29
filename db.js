const { Pool } = require('pg');
const bcrypt = require('bcrypt');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && process.env.DATABASE_URL.includes('render')
    ? { rejectUnauthorized: false }
    : false
});

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      name TEXT NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      subject TEXT DEFAULT '',
      message TEXT NOT NULL,
      status TEXT DEFAULT 'pending',
      reply TEXT DEFAULT '',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  const { rows } = await pool.query('SELECT id FROM admins LIMIT 1');
  if (rows.length === 0) {
    const hash = bcrypt.hashSync('Asl1n1nS1fa3li!2026#Güçlü', 10);
    await pool.query(
      'INSERT INTO admins (email, password, name) VALUES ($1, $2, $3)',
      ['duygucaliskan1978@gmail.com', hash, 'Aslı']
    );
    console.log('Admin oluşturuldu: duygucaliskan1978@gmail.com');
  }
}

module.exports = { pool, initDB };