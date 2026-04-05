const { Pool } = require('pg');
const bcrypt = require('bcrypt');
require('dotenv').config();

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

async function createAdmin() {
    const email = 'admin@safepass.com';
    const password = 'admin123';
    const hash = await bcrypt.hash(password, 10);

    try {
        await pool.query('DELETE FROM users WHERE email = $1', [email]);
        await pool.query('INSERT INTO users (email, password_hash) VALUES ($1, $2)', [email, hash]);
        console.log("✅ Utilisateur admin créé avec succès !");
        console.log("Email:", email);
        console.log("Hash généré:", hash);
    } catch (err) {
        console.error("❌ Erreur:", err);
    } finally {
        pool.end();
    }
}

createAdmin();