require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET_TOKEN;

if (!process.env.DATABASE_URL) {
  console.error('❌ FATAL: DATABASE_URL is not set.');
  process.exit(1);
}
if (!ADMIN_SECRET || ADMIN_SECRET.length < 16) {
  console.error('❌ FATAL: ADMIN_SECRET_TOKEN must be at least 16 characters.');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

async function initDatabase() {
  const query = `
    CREATE TABLE IF NOT EXISTS subscriptions (
      id SERIAL PRIMARY KEY,
      request_code VARCHAR(32) UNIQUE NOT NULL,
      full_name VARCHAR(120) NOT NULL,
      email VARCHAR(160) NOT NULL,
      plan VARCHAR(100) NOT NULL,
      amount NUMERIC(10, 2) NOT NULL DEFAULT 50.00,
      currency VARCHAR(10) NOT NULL DEFAULT 'USD',
      duration_note VARCHAR(150),
      status VARCHAR(20) NOT NULL DEFAULT 'pending',
      admin_reply TEXT DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_subscriptions_code ON subscriptions(request_code);
    CREATE INDEX IF NOT EXISTS idx_subscriptions_status ON subscriptions(status);
  `;
  await pool.query(query);
  console.log('✅ PostgreSQL table "subscriptions" is ready.');
}

app.set('trust proxy', 1);

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use((req, res, next) => {
  if (process.env.NODE_ENV === 'production' && req.headers['x-forwarded-proto'] !== 'https') {
    return res.redirect(301, `https://${req.headers.host}${req.url}`);
  }
  next();
});

const allowedOrigins = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(',').map(o => o.trim())
  : '*';

app.use(cors({ origin: allowedOrigins }));
app.use(express.json({ limit: '64kb' }));

const publicLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  message: { error: 'تم تجاوز الحد المسموح من الطلبات، حاول بعد قليل.' }
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: { error: 'تم تجاوز حد طلبات الإدارة.' }
});

function generateRequestCode() {
  const rand = crypto.randomBytes(3).toString('hex').toUpperCase();
  const timePart = Date.now().toString(36).toUpperCase().slice(-4);
  return `AETH-${timePart}-${rand}`;
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function requireAdminAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

  if (!token) {
    return res.status(401).json({ error: 'مطلوب رمز مصادقة الأدمن.' });
  }

  const a = Buffer.from(token);
  const b = Buffer.from(ADMIN_SECRET);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: 'رمز الأدمن غير صحيح.' });
  }
  next();
}

app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({
      status: 'ok',
      service: 'AETHER Studio Server',
      database: 'connected',
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(500).json({ status: 'error', database: 'disconnected' });
  }
});

app.post('/api/subscriptions', publicLimiter, async (req, res) => {
  try {
    const fullName = String(req.body.full_name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const plan = String(req.body.plan || 'AETHER ULTRA').trim();
    const durationNote = String(req.body.duration_note || '').trim();
    const amount = Number(req.body.amount);

    if (fullName.length < 2 || fullName.length > 120) {
      return res.status(400).json({ error: 'يرجى إدخال الاسم الكامل بشكل صحيح.' });
    }
    if (!isValidEmail(email) || email.length > 160) {
      return res.status(400).json({ error: 'يرجى إدخال بريد إلكتروني صحيح.' });
    }
    if (!plan || plan.length > 100) {
      return res.status(400).json({ error: 'يرجى تحديد الخطة المطلوبة.' });
    }
    if (!Number.isFinite(amount) || amount <= 0 || amount > 1000000) {
      return res.status(400).json({ error: 'المبلغ المدخل غير صالح.' });
    }

    const requestCode = generateRequestCode();

    const insertSql = `
      INSERT INTO subscriptions (request_code, full_name, email, plan, amount, duration_note)
      VALUES ($1, $2, $3, $4, $5, $6)
      RETURNING id, request_code, full_name, email, plan, amount, duration_note, status, admin_reply, created_at
    `;
    const { rows } = await pool.query(insertSql, [
      requestCode,
      fullName,
      email,
      plan,
      amount,
      durationNote
    ]);

    res.status(201).json({
      message: 'تم استلام طلب الاشتراك بنجاح.',
      subscription: rows[0]
    });
  } catch (err) {
    console.error('POST /api/subscriptions error:', err);
    res.status(500).json({ error: 'حدث خطأ داخلي أثناء حفظ الطلب.' });
  }
});

app.get('/api/subscriptions/:code', publicLimiter, async (req, res) => {
  try {
    const code = String(req.params.code || '').trim().toUpperCase();
    if (!/^AETH-[A-Z0-9-]+$/.test(code)) {
      return res.status(400).json({ error: 'صيغة رقم الطلب غير صحيحة.' });
    }

    const selectSql = `
      SELECT request_code, full_name, email, plan, amount, duration_note, status, admin_reply, created_at, updated_at
      FROM subscriptions
      WHERE request_code = $1
    `;
    const { rows } = await pool.query(selectSql, [code]);

    if (!rows.length) {
      return res.status(404).json({ error: 'لم يتم العثور على طلب بهذا الرقم.' });
    }

    res.json({ subscription: rows[0] });
  } catch (err) {
    console.error('GET /api/subscriptions/:code error:', err);
    res.status(500).json({ error: 'تعذر جلب حالة الطلب.' });
  }
});

app.get('/api/admin/subscriptions', adminLimiter, requireAdminAuth, async (req, res) => {
  try {
    const statusFilter = String(req.query.status || '').trim();
    let sql = `
      SELECT id, request_code, full_name, email, plan, amount, duration_note, status, admin_reply, created_at, updated_at
      FROM subscriptions
    `;
    const params = [];

    if (['pending', 'approved', 'rejected'].includes(statusFilter)) {
      sql += ` WHERE status = $1`;
      params.push(statusFilter);
    }
    sql += ` ORDER BY created_at DESC`;

    const { rows } = await pool.query(sql, params);

    const stats = {
      total: rows.length,
      pending: rows.filter(r => r.status === 'pending').length,
      approved: rows.filter(r => r.status === 'approved').length,
      rejected: rows.filter(r => r.status === 'rejected').length,
      approvedRevenue: rows
        .filter(r => r.status === 'approved')
        .reduce((sum, r) => sum + Number(r.amount || 0), 0)
    };

    res.json({ subscriptions: rows, stats });
  } catch (err) {
    console.error('GET /api/admin/subscriptions error:', err);
    res.status(500).json({ error: 'تعذر جلب الطلبات من قاعدة البيانات.' });
  }
});

app.patch('/api/admin/subscriptions/:id', adminLimiter, requireAdminAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'معرّف الطلب غير صالح.' });
    }

    const status = String(req.body.status || '').trim();
    const adminReply = String(req.body.admin_reply || '').trim();

    if (!['approved', 'rejected', 'pending'].includes(status)) {
      return res.status(400).json({ error: 'الحالة يجب أن تكون approved أو rejected أو pending.' });
    }
    if (adminReply.length > 2000) {
      return res.status(400).json({ error: 'الرسالة طويلة جداً (الحد الأقصى 2000 حرف).' });
    }

    const updateSql = `
      UPDATE subscriptions
      SET status = $1, admin_reply = $2, updated_at = NOW()
      WHERE id = $3
      RETURNING id, request_code, full_name, email, plan, amount, duration_note, status, admin_reply, created_at, updated_at
    `;
    const { rows } = await pool.query(updateSql, [status, adminReply, id]);

    if (!rows.length) {
      return res.status(404).json({ error: 'الطلب غير موجود.' });
    }

    res.json({
      message: 'تم تحديث حالة الطلب وإرسال الرد بنجاح.',
      subscription: rows[0]
    });
  } catch (err) {
    console.error('PATCH /api/admin/subscriptions/:id error:', err);
    res.status(500).json({ error: 'فشل تحديث الطلب.' });
  }
});

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`🚀 AETHER Server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('❌ Database initialization failed:', err);
    process.exit(1);
  });
