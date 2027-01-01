require('dotenv').config();
const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const crypto = require('crypto');
const multer = require('multer');
const ExcelJS = require('exceljs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 8080);
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error('DATABASE_URL is missing. The managed PostgreSQL database must be connected.');
  process.exit(1);
}

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public'), {
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('sw.js')) {
      res.setHeader('Cache-Control', 'no-cache');
      return;
    }
    if (filePath.endsWith('.js') || filePath.endsWith('.css') || filePath.endsWith('.png') || filePath.endsWith('.json') || filePath.endsWith('.svg')) {
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    }
  }
}));

const pool = new Pool({
  connectionString: DATABASE_URL,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const sessionSecret = process.env.SESSION_SECRET || crypto.randomBytes(48).toString('hex');
if (!process.env.SESSION_SECRET) {
  console.warn('SESSION_SECRET is not configured. Sessions will be invalidated after a server restart.');
}

app.use(session({
  store: new PgSession({
    pool,
    tableName: 'user_sessions',
    createTableIfMissing: true
  }),
  name: 'gnc.sid',
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const uploadExcel = multer({storage:multer.memoryStorage(),limits:{fileSize:5*1024*1024,files:1},fileFilter:(_req,file,cb)=>{if(/\.xlsx$/i.test(file.originalname))cb(null,true);else cb(new Error('Format invalide. Utilisez un fichier Excel .xlsx.'));}});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Trop de tentatives. Réessaie dans 15 minutes.' }
});

function cleanEmail(value) {
  return String(value || '').trim().toLowerCase();
}
function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) && value.length <= 254;
}
function asyncRoute(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Connexion requise.' });
  next();
}
function requireSameOrigin(req, res, next) {
  const origin = req.get('origin');
  if (origin) {
    try {
      const parsed = new URL(origin);
      if (parsed.host !== req.get('host')) return res.status(403).json({ error: 'Origine refusée.' });
    } catch (_) {
      return res.status(403).json({ error: 'Origine invalide.' });
    }
  }
  next();
}
function slugify(value) {
  return String(value || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'etablissement';
}
async function createTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_users (
      id UUID PRIMARY KEY,
      full_name VARCHAR(120) NOT NULL,
      email VARCHAR(254) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS organizations (
      id UUID PRIMARY KEY,
      name VARCHAR(160) NOT NULL,
      slug VARCHAR(80) NOT NULL UNIQUE,
      created_by UUID NOT NULL REFERENCES app_users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS organization_members (
      id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
      role VARCHAR(20) NOT NULL CHECK (role IN ('owner', 'teacher')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (organization_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS organization_invitations (
      id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      email VARCHAR(254) NOT NULL,
      role VARCHAR(20) NOT NULL DEFAULT 'teacher' CHECK (role = 'teacher'),
      token_hash TEXT NOT NULL UNIQUE,
      invited_by UUID NOT NULL REFERENCES app_users(id),
      expires_at TIMESTAMPTZ NOT NULL,
      accepted_at TIMESTAMPTZ,
      revoked_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE organization_invitations ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
      id UUID PRIMARY KEY,
      user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TIMESTAMPTZ NOT NULL,
      used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS school_classes (
      id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      level VARCHAR(20) NOT NULL CHECK (level IN ('6ème','5ème','4ème','3ème')),
      name VARCHAR(80) NOT NULL,
      created_by UUID NOT NULL REFERENCES app_users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (organization_id, name)
    );
    CREATE INDEX IF NOT EXISTS idx_classes_org ON school_classes(organization_id);
    CREATE TABLE IF NOT EXISTS school_subjects (
      id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      level VARCHAR(20) NOT NULL CHECK (level IN ('6ème','5ème','4ème','3ème')),
      name VARCHAR(100) NOT NULL,
      coefficient NUMERIC(5,2) NOT NULL CHECK (coefficient > 0),
      created_by UUID NOT NULL REFERENCES app_users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (organization_id, level, name)
    );
    CREATE INDEX IF NOT EXISTS idx_school_subjects_org_level ON school_subjects(organization_id, level);
    CREATE TABLE IF NOT EXISTS students (
      id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      class_id UUID NOT NULL REFERENCES school_classes(id) ON DELETE CASCADE,
      student_number VARCHAR(20) NOT NULL,
      first_name VARCHAR(80) NOT NULL,
      last_name VARCHAR(80) NOT NULL,
      gender VARCHAR(12),
      birth_date DATE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(class_id, student_number)
    );

    CREATE TABLE IF NOT EXISTS student_grades (
      id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      class_id UUID NOT NULL REFERENCES school_classes(id) ON DELETE CASCADE,
      student_id UUID NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      subject_id UUID NOT NULL REFERENCES school_subjects(id) ON DELETE CASCADE,
      semester SMALLINT NOT NULL CHECK (semester IN (1,2)),
      devoir1 NUMERIC(4,2) CHECK (devoir1 BETWEEN 0 AND 20),
      devoir2 NUMERIC(4,2) CHECK (devoir2 BETWEEN 0 AND 20),
      composition NUMERIC(4,2) CHECK (composition BETWEEN 0 AND 20),
      updated_by UUID NOT NULL REFERENCES app_users(id),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(student_id, subject_id, semester)
    );
    CREATE INDEX IF NOT EXISTS idx_student_grades_class ON student_grades(class_id, student_id, semester);

    CREATE INDEX IF NOT EXISTS idx_students_class ON students(class_id, last_name, first_name);
    CREATE INDEX IF NOT EXISTS idx_members_user ON organization_members(user_id);
    CREATE INDEX IF NOT EXISTS idx_members_org ON organization_members(organization_id);
    CREATE INDEX IF NOT EXISTS idx_invites_org ON organization_invitations(organization_id);
  `);
}

app.get('/api/health', asyncRoute(async (_req, res) => {
  await pool.query('SELECT 1');
  res.json({ status: 'ok', database: 'connected', service: 'gestion-notes-college' });
}));

app.post('/api/auth/register', authLimiter, requireSameOrigin, asyncRoute(async (req, res) => {
  const fullName = String(req.body.fullName || '').trim();
  const email = cleanEmail(req.body.email);
  const password = String(req.body.password || '');
  if (fullName.length < 2 || fullName.length > 120) return res.status(400).json({ error: 'Indique un nom complet valide.' });
  if (!validEmail(email)) return res.status(400).json({ error: 'Adresse e-mail invalide.' });
  if (password.length < 12 || password.length > 200) return res.status(400).json({ error: 'Le mot de passe doit contenir au moins 12 caractères.' });

  const passwordHash = await bcrypt.hash(password, 12);
  const id = crypto.randomUUID();
  try {
    await pool.query(
      'INSERT INTO app_users (id, full_name, email, password_hash) VALUES ($1, $2, $3, $4)',
      [id, fullName, email, passwordHash]
    );
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Un compte existe déjà avec cette adresse e-mail.' });
    throw err;
  }
  await new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
  req.session.userId = id;
  await new Promise((resolve, reject) => req.session.save(err => err ? reject(err) : resolve()));
  res.status(201).json({ user: { id, fullName, email } });
}));

app.post('/api/auth/login', authLimiter, requireSameOrigin, asyncRoute(async (req, res) => {
  const email = cleanEmail(req.body.email);
  const password = String(req.body.password || '');
  if (!validEmail(email) || !password) return res.status(400).json({ error: 'E-mail ou mot de passe invalide.' });
  const result = await pool.query('SELECT id, full_name, email, password_hash FROM app_users WHERE email = $1', [email]);
  const user = result.rows[0];
  const ok = user ? await bcrypt.compare(password, user.password_hash) : false;
  if (!ok) return res.status(401).json({ error: 'E-mail ou mot de passe incorrect.' });
  await new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
  req.session.userId = user.id;
  await new Promise((resolve, reject) => req.session.save(err => err ? reject(err) : resolve()));
  res.json({ user: { id: user.id, fullName: user.full_name, email: user.email } });
}));

app.get('/api/auth/me', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    'SELECT id, full_name, email FROM app_users WHERE id = $1',
    [req.session.userId]
  );
  if (!result.rows[0]) {
    req.session.destroy(() => {});
    return res.status(401).json({ error: 'Session invalide.' });
  }
  const user = result.rows[0];
  res.json({ user: { id: user.id, fullName: user.full_name, email: user.email } });
}));

app.post('/api/auth/logout', requireSameOrigin, (req, res, next) => {
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie('gnc.sid', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict' });
    res.json({ ok: true });
  });
});

app.post('/api/auth/change-password', requireAuth, requireSameOrigin, asyncRoute(async (req, res) => {
  const userId = req.session.userId;
  const currentPassword = String(req.body && req.body.currentPassword || '');
  const newPassword = String(req.body && req.body.newPassword || '');
  const confirmPassword = String(req.body && req.body.confirmPassword || '');
  if (!currentPassword || !newPassword || !confirmPassword) return res.status(400).json({ error: 'Renseignez l\'ancien et le nouveau mot de passe.' });
  if (newPassword.length < 6) return res.status(400).json({ error: 'Le nouveau mot de passe doit contenir au moins 6 caractères.' });
  if (newPassword !== confirmPassword) return res.status(400).json({ error: 'Les nouveaux mots de passe ne correspondent pas.' });
  const result = await pool.query('SELECT password_hash FROM app_users WHERE id = $1', [userId]);
  if (!result.rows[0]) return res.status(404).json({ error: 'Utilisateur introuvable.' });
  const ok = await bcrypt.compare(currentPassword, result.rows[0].password_hash);
  if (!ok) return res.status(401).json({ error: 'L\'ancien mot de passe est incorrect.' });
  const newHash = await bcrypt.hash(newPassword, 12);
  await pool.query('UPDATE app_users SET password_hash = $1, updated_at = NOW() WHERE id = $2', [newHash, userId]);
  res.json({ ok: true });
}));

app.get('/api/organizations', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT o.id, o.name, o.slug, m.role
     FROM organizations o
     JOIN organization_members m ON m.organization_id = o.id
     WHERE m.user_id = $1 ORDER BY o.name`,
    [req.session.userId]
  );
  res.json({ organizations: result.rows });
}));

app.post('/api/organizations', requireAuth, requireSameOrigin, asyncRoute(async (req, res) => {
  const name = String(req.body.name || '').trim();
  if (name.length < 2 || name.length > 160) return res.status(400).json({ error: 'Le nom de l’établissement doit contenir entre 2 et 160 caractères.' });
  const client = await pool.connect();
  const orgId = crypto.randomUUID();
  try {
    await client.query('BEGIN');
    const base = slugify(name);
    const slug = base + '-' + crypto.randomBytes(3).toString('hex');
    await client.query(
      'INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)',
      [orgId, name, slug, req.session.userId]
    );
    await client.query(
      "INSERT INTO organization_members (id, organization_id, user_id, role) VALUES ($1, $2, $3, 'owner')",
      [crypto.randomUUID(), orgId, req.session.userId]
    );
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
  res.status(201).json({ organization: { id: orgId, name, role: 'owner' } });
}));

app.get('/api/organizations/:id/classes', requireAuth, asyncRoute(async (req, res) => {
  const membership = await pool.query('SELECT role FROM organization_members WHERE organization_id = $1 AND user_id = $2',[req.params.id,req.session.userId]);
  if (!membership.rows[0]) return res.status(403).json({error:'Accès refusé à cet établissement.'});
  const defaults=['6ème','5ème','4ème','3ème'].flatMap(level=>['A','B','C','D','E','F'].map(letter=>({level,name:level+' '+letter})));
  for (const item of defaults) await pool.query(
    'INSERT INTO school_classes (id,organization_id,level,name,created_by) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (organization_id,name) DO NOTHING',
    [crypto.randomUUID(),req.params.id,item.level,item.name,req.session.userId]
  );
  const result=await pool.query("SELECT id,level,name FROM school_classes WHERE organization_id=$1 ORDER BY CASE level WHEN '6ème' THEN 1 WHEN '5ème' THEN 2 WHEN '4ème' THEN 3 WHEN '3ème' THEN 4 ELSE 5 END,name",[req.params.id]);
  res.json({classes:result.rows,role:membership.rows[0].role});
}));
const DEFAULT_SUBJECTS = {
  '6ème': [['Rédaction',2],['Texte suivi de questions',1],['Orthographe',1],['Math',3],['Anglais',2],['Histo-Géo',2],['SVT',2],['E.C',1],['EPS',2],['Art',2],['Conduite',1]],
  '5ème': [['Rédaction',2],['Texte suivi de questions',1],['Orthographe',1],['Math',3],['Anglais',2],['Histo-Géo',2],['SVT',2],['E.C',1],['EPS',2],['Art',2],['Conduite',1]],
  '4ème': [['Rédaction',2],['Texte suivi de questions',1],['Orthographe',1],['Maths',3],['Anglais',2],['Histo-Géo',2],['E.C',1],['SVT',2],['Sciences physiques',2],['Espagnol',2],['EPS',2],['Art',2],['Conduite',1]],
  '3ème': [['Rédaction',2],['Texte suivi de questions',1],['Orthographe',1],['Maths',3],['Anglais',2],['Histo-Géo',2],['E.C',1],['SVT',2],['Sciences physiques',2],['Espagnol',2],['EPS',2],['Art',2],['Conduite',1]]
};

app.get('/api/organizations/:id/subjects', requireAuth, asyncRoute(async (req,res) => {
  const member = await pool.query('SELECT role FROM organization_members WHERE organization_id=$1 AND user_id=$2',[req.params.id,req.session.userId]);
  if (!member.rows[0]) return res.status(403).json({error:'Accès refusé à cet établissement.'});
  for (const [level, subjects] of Object.entries(DEFAULT_SUBJECTS)) {
    for (const [name, coefficient] of subjects) {
      await pool.query(
        'INSERT INTO school_subjects(id,organization_id,level,name,coefficient,created_by) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(organization_id,level,name) DO NOTHING',
        [crypto.randomUUID(),req.params.id,level,name,coefficient,req.session.userId]
      );
    }
  }
  const result = await pool.query(
    `SELECT id,level,name,coefficient
     FROM school_subjects
     WHERE organization_id=$1
     ORDER BY
       CASE level WHEN '6ème' THEN 1 WHEN '5ème' THEN 2 WHEN '4ème' THEN 3 ELSE 4 END,
       CASE
         WHEN level IN ('6ème','5ème') THEN array_position(ARRAY['Rédaction','Texte suivi de questions','Orthographe','Math','Anglais','Histo-Géo','SVT','E.C','EPS','Art','Conduite']::varchar[], name)
         ELSE array_position(ARRAY['Rédaction','Texte suivi de questions','Orthographe','Maths','Anglais','Histo-Géo','E.C','SVT','Sciences physiques','Espagnol','EPS','Art','Conduite']::varchar[], name)
       END`,
    [req.params.id]
  );
  res.json({subjects:result.rows,role:member.rows[0].role});
}));

app.post('/api/organizations/:id/classes', requireAuth, requireSameOrigin, asyncRoute(async (req,res)=>{
  const level=String(req.body.level||'').trim(), suffix=String(req.body.className||'').trim();
  if(!['6ème','5ème','4ème','3ème'].includes(level)) return res.status(400).json({error:'Choisissez un niveau valide.'});
  if(suffix.length<1||suffix.length>30) return res.status(400).json({error:'Indiquez un nom de classe de 1 à 30 caractères.'});
  const member=await pool.query('SELECT role FROM organization_members WHERE organization_id=$1 AND user_id=$2',[req.params.id,req.session.userId]);
  if(!member.rows[0]) return res.status(403).json({error:'Accès refusé à cet établissement.'});
  if(member.rows[0].role!=='owner') return res.status(403).json({error:'Seul le responsable peut créer une classe.'});
  const name=level+' '+suffix;
  try{
    const result=await pool.query('INSERT INTO school_classes (id,organization_id,level,name,created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id,level,name',[crypto.randomUUID(),req.params.id,level,name,req.session.userId]);
    res.status(201).json({class:result.rows[0]});
  }catch(err){if(err.code==='23505')return res.status(409).json({error:'Cette classe existe déjà dans cet établissement.'});throw err;}
}));


app.get('/api/organizations/:id/classes/:classId/grades', requireAuth, asyncRoute(async (req,res) => {
  if (!await checkClassAccess(req.params.id,req.params.classId,req.session.userId)) return res.status(403).json({error:'Accès refusé à cette classe.'});
  const studentId=String(req.query.studentId||'');
  if(!studentId) return res.status(400).json({error:'Sélectionnez un élève.'});
  const student=await pool.query('SELECT id FROM students WHERE id=$1 AND class_id=$2 AND organization_id=$3',[studentId,req.params.classId,req.params.id]);
  if(!student.rows[0]) return res.status(404).json({error:'Élève introuvable dans cette classe.'});
  const q=await pool.query(
    `SELECT s.id AS subject_id,s.name,s.coefficient,
      MAX(CASE WHEN g.semester=1 THEN g.devoir1 END) AS s1_d1,
      MAX(CASE WHEN g.semester=1 THEN g.devoir2 END) AS s1_d2,
      MAX(CASE WHEN g.semester=1 THEN g.composition END) AS s1_comp,
      MAX(CASE WHEN g.semester=2 THEN g.devoir1 END) AS s2_d1,
      MAX(CASE WHEN g.semester=2 THEN g.devoir2 END) AS s2_d2,
      MAX(CASE WHEN g.semester=2 THEN g.composition END) AS s2_comp
     FROM school_subjects s
     JOIN school_classes c ON c.level=s.level AND c.id=$2
     LEFT JOIN student_grades g ON g.subject_id=s.id AND g.student_id=$3
     WHERE s.organization_id=$1
     GROUP BY s.id,s.name,s.coefficient
     ORDER BY CASE WHEN s.level IN ('6ème','5ème') THEN array_position(ARRAY['Rédaction','Texte suivi de questions','Orthographe','Math','Anglais','Histo-Géo','SVT','E.C','EPS','Art','Conduite']::varchar[],s.name)
       ELSE array_position(ARRAY['Rédaction','Texte suivi de questions','Orthographe','Maths','Anglais','Histo-Géo','E.C','SVT','Sciences physiques','Espagnol','EPS','Art','Conduite']::varchar[],s.name) END`,
    [req.params.id,req.params.classId,studentId]
  );
  res.json({subjects:q.rows});
}));

app.get('/api/organizations/:id/classes/:classId/ranking-data', requireAuth, asyncRoute(async (req,res) => {
  if (!await checkClassAccess(req.params.id,req.params.classId,req.session.userId)) return res.status(403).json({error:'Accès refusé à cette classe.'});
  const q = await pool.query(
    `SELECT st.id AS student_id, st.student_number, st.first_name, st.last_name,
            s.id AS subject_id, s.name AS subject_name, s.coefficient,
            g.semester, g.devoir1, g.devoir2, g.composition
     FROM students st
     JOIN school_classes c ON c.id=st.class_id AND c.organization_id=st.organization_id
     JOIN school_subjects s ON s.organization_id=st.organization_id AND s.level=c.level
     LEFT JOIN student_grades g ON g.student_id=st.id AND g.subject_id=s.id
     WHERE st.organization_id=$1 AND st.class_id=$2
     ORDER BY st.last_name, st.first_name, s.name`,
    [req.params.id,req.params.classId]
  );
  res.json({rows:q.rows});
}));

app.put('/api/organizations/:id/classes/:classId/grades', requireAuth, requireSameOrigin, asyncRoute(async (req,res) => {
  if (!await checkClassAccess(req.params.id,req.params.classId,req.session.userId)) return res.status(403).json({error:'Accès refusé à cette classe.'});
  const studentId=String(req.body.studentId||''),semester=Number(req.body.semester),grades=req.body.grades;
  if(!studentId||![1,2].includes(semester)||!Array.isArray(grades)||grades.length>20)return res.status(400).json({error:'Données de notes invalides.'});
  const student=await pool.query('SELECT id FROM students WHERE id=$1 AND class_id=$2 AND organization_id=$3',[studentId,req.params.classId,req.params.id]);
  if(!student.rows[0])return res.status(404).json({error:'Élève introuvable dans cette classe.'});
  const ids=[...new Set(grades.map(g=>String(g.subjectId||'')))];
  const allowed=await pool.query('SELECT id FROM school_subjects WHERE organization_id=$1 AND level=(SELECT level FROM school_classes WHERE id=$2) AND id=ANY($3::uuid[])',[req.params.id,req.params.classId,ids]);
  if(allowed.rows.length!==ids.length)return res.status(400).json({error:'Une discipline ne correspond pas à cette classe.'});
  const mark=v=>{if(v===null||v===undefined||v==='')return null;const n=Number(v);return Number.isFinite(n)&&n>=0&&n<=20?n:undefined;};
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    for(const g of grades){
      const d1=mark(g.devoir1),d2=mark(g.devoir2),comp=mark(g.composition);
      if(d1===undefined||d2===undefined||comp===undefined)throw Object.assign(new Error('Chaque note doit être comprise entre 0 et 20.'),{statusCode:400});
      await client.query('INSERT INTO student_grades(id,organization_id,class_id,student_id,subject_id,semester,devoir1,devoir2,composition,updated_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(student_id,subject_id,semester) DO UPDATE SET devoir1=EXCLUDED.devoir1,devoir2=EXCLUDED.devoir2,composition=EXCLUDED.composition,updated_by=EXCLUDED.updated_by,updated_at=NOW()',[crypto.randomUUID(),req.params.id,req.params.classId,studentId,g.subjectId,semester,d1,d2,comp,req.session.userId]);
    }
    await client.query('COMMIT');
  }catch(e){await client.query('ROLLBACK');if(e.statusCode)return res.status(e.statusCode).json({error:e.message});throw e;}
  finally{client.release();}
  res.json({ok:true,saved:grades.length});
}));

// Students: every endpoint checks that the signed-in user belongs to the school.
async function checkClassAccess(orgId,classId,userId){
 const q=await pool.query('SELECT c.id FROM school_classes c JOIN organization_members m ON m.organization_id=c.organization_id WHERE c.id=$1 AND c.organization_id=$2 AND m.user_id=$3',[classId,orgId,userId]);return !!q.rows[0];
}
async function checkClassOwner(orgId,classId,userId){
 const q=await pool.query('SELECT c.id FROM school_classes c JOIN organization_members m ON m.organization_id=c.organization_id WHERE c.id=$1 AND c.organization_id=$2 AND m.user_id=$3 AND m.role=\'owner\'',[classId,orgId,userId]);return !!q.rows[0];
}
function normalizeGender(value){const v=String(value||'').trim().toLowerCase();if(!v)return null;if(['m','masculin','garçon','garcon','male'].includes(v))return 'M';if(['f','féminin','feminin','fille','female'].includes(v))return 'F';return null;}
function validDateOrNull(value){if(value===null||value===undefined||value==='')return null;const d=new Date(value);if(Number.isNaN(d.getTime()))return undefined;return d.toISOString().slice(0,10);}
async function nextStudentNumber(db,classId){const q=await db.query('SELECT COALESCE(MAX(student_number::integer),0)+1 AS n FROM students WHERE class_id=$1',[classId]);return Number(q.rows[0].n);}
app.get('/api/organizations/:id/classes/:classId/students',requireAuth,asyncRoute(async(req,res)=>{if(!await checkClassAccess(req.params.id,req.params.classId,req.session.userId))return res.status(403).json({error:'Accès refusé à cette classe.'});const q=await pool.query('SELECT id,student_number,first_name,last_name,gender,birth_date FROM students WHERE class_id=$1 ORDER BY last_name,first_name',[req.params.classId]);res.json({students:q.rows});}));
app.post('/api/organizations/:id/classes/:classId/students',requireAuth,requireSameOrigin,asyncRoute(async(req,res)=>{
 if(!await checkClassOwner(req.params.id,req.params.classId,req.session.userId))return res.status(403).json({error:'Seul le responsable peut ajouter un élève.'});
 const first=String(req.body.firstName||'').trim(),last=String(req.body.lastName||'').trim(),gender=normalizeGender(req.body.gender),birth=validDateOrNull(req.body.birthDate);
 if(!first||first.length>80||!last||last.length>80)return res.status(400).json({error:'Renseignez un prénom et un nom (80 caractères maximum).'});
 if(req.body.gender&&!gender)return res.status(400).json({error:'Sexe invalide. Choisissez Féminin ou Masculin.'});if(birth===undefined)return res.status(400).json({error:'Date de naissance invalide.'});
 const c=await pool.connect();try{await c.query('BEGIN');await c.query('SELECT id FROM school_classes WHERE id=$1 FOR UPDATE',[req.params.classId]);const n=await nextStudentNumber(c,req.params.classId);const q=await c.query('INSERT INTO students(id,organization_id,class_id,student_number,first_name,last_name,gender,birth_date) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,student_number,first_name,last_name,gender,birth_date',[crypto.randomUUID(),req.params.id,req.params.classId,String(n).padStart(3,'0'),first,last,gender,birth]);await c.query('COMMIT');res.status(201).json({student:q.rows[0]});}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}));
app.put('/api/organizations/:id/classes/:classId/students/:studentId',requireAuth,requireSameOrigin,asyncRoute(async(req,res)=>{
 if(!await checkClassOwner(req.params.id,req.params.classId,req.session.userId))return res.status(403).json({error:'Seul le responsable peut modifier une fiche élève.'});
 const first=String(req.body.firstName||'').trim(),last=String(req.body.lastName||'').trim(),gender=normalizeGender(req.body.gender),birth=validDateOrNull(req.body.birthDate);
 if(!first||first.length>80||!last||last.length>80)return res.status(400).json({error:'Renseignez un prénom et un nom.'});if(req.body.gender&&!gender)return res.status(400).json({error:'Sexe invalide.'});if(birth===undefined)return res.status(400).json({error:'Date de naissance invalide.'});
 const q=await pool.query('UPDATE students SET first_name=$1,last_name=$2,gender=$3,birth_date=$4,updated_at=NOW() WHERE id=$5 AND class_id=$6 RETURNING id,student_number,first_name,last_name,gender,birth_date',[first,last,gender,birth,req.params.studentId,req.params.classId]);if(!q.rows[0])return res.status(404).json({error:'Élève introuvable.'});res.json({student:q.rows[0]});
}));
app.delete('/api/organizations/:id/classes/:classId/students/:studentId',requireAuth,requireSameOrigin,asyncRoute(async(req,res)=>{
 if(!await checkClassOwner(req.params.id,req.params.classId,req.session.userId))return res.status(403).json({error:'Seul le responsable peut supprimer un élève.'});const q=await pool.query('DELETE FROM students WHERE id=$1 AND class_id=$2 RETURNING id',[req.params.studentId,req.params.classId]);if(!q.rows[0])return res.status(404).json({error:'Élève introuvable.'});res.json({ok:true});
}));
app.get('/api/organizations/:id/classes/:classId/students-template',requireAuth,asyncRoute(async(req,res)=>{
 if(!await checkClassOwner(req.params.id,req.params.classId,req.session.userId))return res.status(403).json({error:'Accès refusé à cette classe.'});const wb=new ExcelJS.Workbook(),sh=wb.addWorksheet('Élèves');sh.columns=[{header:'Prénom',key:'firstName',width:24},{header:'Nom',key:'lastName',width:24},{header:'Sexe (F/M)',key:'gender',width:16},{header:'Date de naissance (AAAA-MM-JJ)',key:'birthDate',width:30}];sh.getRow(1).font={bold:true};const b=await wb.xlsx.writeBuffer();res.setHeader('Content-Type','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');res.setHeader('Content-Disposition','attachment; filename="modele_liste_eleves.xlsx"');res.send(Buffer.from(b));
}));
app.post('/api/organizations/:id/classes/:classId/students-import',requireAuth,requireSameOrigin,uploadExcel.single('file'),asyncRoute(async(req,res)=>{
 if(!await checkClassOwner(req.params.id,req.params.classId,req.session.userId))return res.status(403).json({error:'Seul le responsable peut importer des élèves.'});if(!req.file)return res.status(400).json({error:'Sélectionnez un fichier Excel .xlsx.'});
 const wb=new ExcelJS.Workbook();await wb.xlsx.load(req.file.buffer);const sh=wb.worksheets[0];if(!sh||sh.rowCount<2)return res.status(400).json({error:'Le fichier ne contient aucune ligne d’élève.'});
 const headers=sh.getRow(1).values.map(v=>String(v||'').trim().toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,''));const find=names=>headers.findIndex(h=>names.includes(h));const pc=find(['prenom']),nc=find(['nom']),gc=find(['sexe (f/m)','sexe']),bc=find(['date de naissance (aaaa-mm-jj)','date de naissance']);if(pc<0||nc<0)return res.status(400).json({error:'Colonnes Prénom et Nom introuvables. Téléchargez le modèle Excel.'});
 const parsed=[],issues=[];for(let i=2;i<=sh.rowCount;i++){const row=sh.getRow(i),first=String(row.getCell(pc).text||'').trim(),last=String(row.getCell(nc).text||'').trim();if(!first&&!last)continue;if(!first||!last){issues.push('Ligne '+i+': prénom ou nom manquant.');continue;}const raw=gc>=0?row.getCell(gc).text:'',gender=normalizeGender(raw);if(raw&&!gender){issues.push('Ligne '+i+': sexe invalide (F ou M).');continue;}let birth=null;if(bc>=0){const cell=row.getCell(bc);if(cell.value instanceof Date)birth=cell.value.toISOString().slice(0,10);else if(cell.text){birth=validDateOrNull(cell.text);if(birth===undefined){issues.push('Ligne '+i+': date invalide.');continue;}}}parsed.push({first,last,gender,birth});}
 if(!parsed.length)return res.status(400).json({error:issues.length?issues.slice(0,5).join(' '):'Aucun élève valide trouvé.'});
 const c=await pool.connect();let inserted=0;try{await c.query('BEGIN');await c.query('SELECT id FROM school_classes WHERE id=$1 FOR UPDATE',[req.params.classId]);let n=await nextStudentNumber(c,req.params.classId);for(const st of parsed){await c.query('INSERT INTO students(id,organization_id,class_id,student_number,first_name,last_name,gender,birth_date) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[crypto.randomUUID(),req.params.id,req.params.classId,String(n++).padStart(3,'0'),st.first,st.last,st.gender,st.birth]);inserted++;}await c.query('COMMIT');}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}res.json({imported:inserted,skipped:issues.length,issues:issues.slice(0,8)});
}));
app.post('/api/organizations/:id/invitations', requireAuth, requireSameOrigin, asyncRoute(async (req, res) => {
  const email = cleanEmail(req.body.email);
  if (!validEmail(email)) return res.status(400).json({ error: 'Adresse e-mail invalide.' });
  const member = await pool.query(
    "SELECT role FROM organization_members WHERE organization_id = $1 AND user_id = $2",
    [req.params.id, req.session.userId]
  );
  if (!member.rows[0] || member.rows[0].role !== 'owner') return res.status(403).json({ error: 'Seul le responsable de l’établissement peut inviter un collègue.' });
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  await pool.query(
    `UPDATE organization_invitations SET revoked_at = NOW()
     WHERE organization_id = $1 AND email = $2 AND accepted_at IS NULL AND revoked_at IS NULL`,
    [req.params.id, email]
  );
  await pool.query(
    `INSERT INTO organization_invitations
      (id, organization_id, email, role, token_hash, invited_by, expires_at)
     VALUES ($1, $2, $3, 'teacher', $4, $5, NOW() + INTERVAL '7 days')`,
    [crypto.randomUUID(), req.params.id, email, tokenHash, req.session.userId]
  );
  res.status(201).json({
    message: 'Invitation créée. Aucun e-mail n’a été envoyé : le service d’envoi doit encore être configuré.',
    invitationToken: token,
    expiresInDays: 7
  });
}));

app.get('/api/organizations/:id/invitations', requireAuth, asyncRoute(async (req, res) => {
  const member = await pool.query(
    "SELECT role FROM organization_members WHERE organization_id = $1 AND user_id = $2",
    [req.params.id, req.session.userId]
  );
  if (!member.rows[0] || member.rows[0].role !== 'owner') return res.status(403).json({ error: 'Seul le responsable peut consulter les invitations.' });
  const result = await pool.query(
    `SELECT id, email, created_at, expires_at, accepted_at, revoked_at,
       CASE WHEN accepted_at IS NOT NULL THEN 'accepted'
            WHEN revoked_at IS NOT NULL THEN 'revoked'
            WHEN expires_at <= NOW() THEN 'expired'
            ELSE 'pending' END AS status
     FROM organization_invitations WHERE organization_id = $1
     ORDER BY created_at DESC LIMIT 100`,
    [req.params.id]
  );
  res.json({ invitations: result.rows });
}));

app.post('/api/organizations/:id/invitations/:invitationId/renew', requireAuth, requireSameOrigin, asyncRoute(async (req, res) => {
  const member = await pool.query(
    "SELECT role FROM organization_members WHERE organization_id = $1 AND user_id = $2",
    [req.params.id, req.session.userId]
  );
  if (!member.rows[0] || member.rows[0].role !== 'owner') return res.status(403).json({ error: 'Seul le responsable peut renouveler une invitation.' });
  const client = await pool.connect();
  let token;
  try {
    await client.query('BEGIN');
    const found = await client.query(
      `SELECT email FROM organization_invitations
       WHERE id = $1 AND organization_id = $2 AND accepted_at IS NULL AND revoked_at IS NULL
       FOR UPDATE`, [req.params.invitationId, req.params.id]
    );
    if (!found.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Cette invitation ne peut plus être renouvelée.' });
    }
    const email = found.rows[0].email;
    token = crypto.randomBytes(32).toString('base64url');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    await client.query(
      `UPDATE organization_invitations SET revoked_at = NOW()
       WHERE organization_id = $1 AND email = $2 AND accepted_at IS NULL AND revoked_at IS NULL`,
      [req.params.id, email]
    );
    await client.query(
      `INSERT INTO organization_invitations
       (id, organization_id, email, role, token_hash, invited_by, expires_at)
       VALUES ($1, $2, $3, 'teacher', $4, $5, NOW() + INTERVAL '7 days')`,
      [crypto.randomUUID(), req.params.id, email, tokenHash, req.session.userId]
    );
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
  res.json({ message: 'Nouvelle invitation créée. L’ancien code est désormais invalide.', invitationToken: token, expiresInDays: 7 });
}));

app.post('/api/invitations/accept', requireAuth, requireSameOrigin, asyncRoute(async (req, res) => {
  const token = String(req.body.token || '');
  if (token.length < 20 || token.length > 200) return res.status(400).json({ error: 'Invitation invalide.' });
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const inviteResult = await client.query(
      `SELECT id, organization_id, email, role FROM organization_invitations
       WHERE token_hash = $1 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > NOW() FOR UPDATE`,
      [tokenHash]
    );
    const invite = inviteResult.rows[0];
    if (!invite) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Invitation expirée ou invalide.' });
    }
    const userResult = await client.query('SELECT email FROM app_users WHERE id = $1', [req.session.userId]);
    if (!userResult.rows[0] || userResult.rows[0].email !== invite.email) {
      await client.query('ROLLBACK');
      return res.status(403).json({ error: 'Connecte-toi avec l’adresse e-mail qui a reçu cette invitation.' });
    }
    await client.query(
      'INSERT INTO organization_members (id, organization_id, user_id, role) VALUES ($1, $2, $3, $4) ON CONFLICT (organization_id, user_id) DO NOTHING',
      [crypto.randomUUID(), invite.organization_id, req.session.userId, invite.role]
    );
    await client.query('UPDATE organization_invitations SET accepted_at = NOW() WHERE id = $1', [invite.id]);
    await client.query('COMMIT');
    res.json({ ok: true, organizationId: invite.organization_id, role: invite.role });
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}));

app.use('/api', (_req, res) => res.status(404).json({ error: 'Route API introuvable.' }));
app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// Gestionnaire d'erreur 405 personnalisé - aide l'utilisateur à utiliser la bonne méthode
app.use((err, _req, res, _next) => {
  // Si c'est une erreur 405 (méthode non autorisée), on affiche un message utile
  if (err.status === 405) {
    // Extraire la méthode et le chemin de la requête originale
    const method = _req?.method || 'inconnue';
    const originalUrl = _req?.originalUrl || _req?.url || '';
    // Nettoyer le chemin pour correspondre exactement (enlever le préfixe /api si présent)
    const path = originalUrl.startsWith('/api') ? originalUrl : originalUrl;
    const allowed = [];
    // Détecter la route cible en analysant le chemin exact
    const isClassDetail = path.startsWith('/classes/') && !path.includes('/grades');
    const isGradeDetail = path.startsWith('/grades');
    const isStudentDetail = path.startsWith('/students');
    const isInvitationsList = path === '/invitations' || path.startsWith('/invitations/') && !path.includes('/renew') && !path.endsWith('/accept');
    const isInvitationRenew = path.includes('/renew');
    const isInvitationAccept = path.endsWith('/accept');
    const isAuthMe = path === '/auth/me';

    // Routes d'authentification - uniquement POST
    if (path === '/auth/register' || path === '/auth/login' || path === '/auth/logout' || path === '/auth/change-password') {
      allowed.push('POST');
    }
    // Route auth/me - uniquement GET
    if (isAuthMe) allowed.push('GET');
    // Health check - GET
    if (path === '/api/health' || path === '/health') allowed.push('GET');
    // Organizations - liste/création au niveau racine, détails avec ID
    if (path === '/organizations') {
      allowed.push('GET', 'POST'); // liste vs création
    } else if (path.startsWith('/organizations/') && !path.includes('/invitations')) {
      allowed.push('GET', 'PUT', 'DELETE'); // détail
    }
    // Classes - liste/création au niveau racine, détails avec ID (hors grades)
    if (path === '/classes') {
      allowed.push('GET', 'POST'); // liste vs création
    } else if (isClassDetail) {
      allowed.push('GET', 'PUT', 'DELETE'); // détail
    }
    // Grades - POST et PUT
    if (isGradeDetail) allowed.push('POST', 'PUT');
    // Students - toutes les méthodes
    if (isStudentDetail) allowed.push('GET', 'POST', 'PUT', 'DELETE');
    // Invitations - liste/création au niveau racine, renouveler et accepter
    if (isInvitationsList) {
      allowed.push('GET', 'POST'); // liste vs création
    } else if (isInvitationRenew) {
      allowed.push('POST'); // renouveler
    } else if (isInvitationAccept) {
      allowed.push('POST'); // accepter
    }

    const suggestion = allowed.length ? `Essayez ${allowed.join(' ou ')}` : 'Vérifiez la documentation';
    const availableMethods = allowed.length > 0 ? allowed : [];
    return res.status(405).json({
      error: 'Méthode non autorisée pour ' + path,
      message: `Vous avez utilisé ${method} mais cette route attend ${suggestion}.\n\nRoutes disponibles :`,
      availableMethods: allowed.length > 0 ? allowed.map(m => `  ${m} ${path}`).join('\n') : 'Aucune méthode détectée pour cette route',
      correctMethods: allowed.length > 0 ? allowed : [],
      path: path
    });
  }
  // Sinon, gestionnaire d'erreur serveur normal
  console.error('Request error:', err.message);
  if (res.headersSent) return;
  res.status(500).json({ error: 'Une erreur serveur est survenue. Réessaie plus tard.' });
});

async function start() {
  await pool.query('SELECT 1');
  await createTables();
  app.listen(PORT, '0.0.0.0', () => console.log('Gestion Notes Collège server listening on ' + PORT));
}
start().catch(err => {
  console.error('Server startup failed:', err.message);
  process.exit(1);
});

process.on('SIGTERM', async () => {
  await pool.end().catch(() => {});
  process.exit(0);
});