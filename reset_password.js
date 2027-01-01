require('dotenv').config();
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const DB_URL = process.env.DATABASE_URL;
if (!DB_URL) {
  console.error('DATABASE_URL is missing in .env');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DB_URL,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

async function resetPassword(userId, newPassword) {
  const client = await pool.connect();
  try {
    const passwordHash = await bcrypt.hash(newPassword, 12);
    await client.query('BEGIN');
    await client.query(
      'UPDATE app_users SET password_hash = $1, updated_at = NOW() WHERE id = $2',
      [passwordHash, userId]
    );
    await client.query('COMMIT');
    console.log(`✅ Mot de passe mis à jour pour l'utilisateur ${userId}`);
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('❌ Erreur lors de la réinitialisation:', error.message);
    throw error;
  } finally {
    client.release();
  }
}

async function getFirstUserId() {
  const client = await pool.connect();
  try {
    const result = await client.query(
      'SELECT id FROM app_users ORDER BY created_at LIMIT 1'
    );
    return result.rows[0]?.id || null;
  } finally {
    client.release();
  }
}

async function listUsers() {
  const client = await pool.connect();
  try {
    const result = await client.query(
      'SELECT id, email, full_name, created_at FROM app_users ORDER BY created_at'
    );
    return result.rows;
  } finally {
    client.release();
  }
}

(async () => {
  try {
    const users = await listUsers();
    console.log(`👥 Comptes trouvés (${users.length}) :`);
    users.forEach(u => {
      console.log(`   - ${u.email} (ID: ${u.id})`);
    });

    if (users.length === 0) {
      console.error('❌ Aucun utilisateur trouvé dans la base de données.');
      process.exit(1);
    }

    // Utiliser le tout premier utilisateur (généralement l'admin/créateur)
    const userId = users[0].id;
    console.log(`🎯 Réinitialisation pour le premier compte : ${users[0].email}`);

    await resetPassword(userId, 'NouveauMotDePasse2026');

    console.log('🔑 Nouveau mot de passe : NouveauMotDePasse2026');
    console.log('🔒 Hashé avec Bcrypt (12 rounds) dans app_users.password_hash');
  } catch (error) {
    console.error('💥 Erreur critique:', error.message);
    process.exit(1);
  }
})();