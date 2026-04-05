require('dotenv').config();
const express = require('express');
const {Pool} = require('pg');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const path = require('path');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');
const {encrypt, decrypt} = require('./utils/crypto');

const app = express();
const ADMIN_EMAIL = 'admin@safepass.com';

// --- SÉCURITÉ : Headers HTTP avec Helmet ---
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            imgSrc: ["'self'", "data:"],
            connectSrc: ["'self'"],
            fontSrc: ["'self'"],
            objectSrc: ["'none'"],
            frameAncestors: ["'none'"],
        }
    }
}));

// --- SÉCURITÉ : CORS restrictif ---
const corsOptions = {
    origin: process.env.ALLOWED_ORIGIN || 'http://localhost:3000',
    methods: ['GET', 'POST', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    credentials: false
};
app.use(cors(corsOptions));

app.use(express.json({ limit: '10kb' })); // Limite la taille du body
app.use(express.static(path.join(__dirname, 'public')));

// --- SÉCURITÉ : Rate limiting sur le login (anti-bruteforce) ---
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 10,                   // 10 tentatives max par IP
    message: { error: "Trop de tentatives. Réessayez dans 15 minutes." },
    standardHeaders: true,
    legacyHeaders: false,
});

// Rate limiting général sur l'API
const apiLimiter = rateLimit({
    windowMs: 60 * 1000, // 1 minute
    max: 60,
    message: { error: "Trop de requêtes." }
});
app.use('/api/', apiLimiter);

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
});

// --- VALIDATION ---
function isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 255;
}

function isValidPassword(password) {
    return typeof password === 'string' && password.length >= 8 && password.length <= 128;
}

// --- ROUTES AUTHENTIFICATION ---

app.post('/api/auth/register', async (req, res) => {
    const {email, password} = req.body;

    if (!email || !password) {
        return res.status(400).json({error: "Email et mot de passe requis"});
    }
    if (!isValidEmail(email)) {
        return res.status(400).json({error: "Format d'email invalide"});
    }
    if (!isValidPassword(password)) {
        return res.status(400).json({error: "Le mot de passe doit faire entre 8 et 128 caractères"});
    }

    try {
        const passwordHash = await bcrypt.hash(password, 12); // 12 tours en prod
        await pool.query(
            'INSERT INTO users (email, password_hash) VALUES ($1, $2)',
            [email.toLowerCase().trim(), passwordHash]
        );
        res.status(201).json({message: "Utilisateur créé avec succès"});
    } catch (error) {
        // Ne pas révéler si l'email existe déjà
        res.status(500).json({error: "Erreur lors de l'inscription"});
    }
});

app.post('/api/auth/login', loginLimiter, async (req, res) => {
    const email = (req.body.email || '').trim().toLowerCase();
    const password = (req.body.password || '').trim();

    if (!email || !password) {
        return res.status(400).json({error: "Identifiants manquants"});
    }

    try {
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        const user = result.rows[0];

        // Timing constant : on compare même si l'utilisateur n'existe pas
        // pour éviter les attaques par timing
        const dummyHash = '$2b$12$invalidhashfortimingprotection000000000000000000000000';
        const hashToCompare = user ? user.password_hash : dummyHash;
        const isMatch = await bcrypt.compare(password, hashToCompare);

        if (!user || !isMatch) {
            return res.status(401).json({error: "Identifiants invalides"});
        }

        const isAdmin = user.email === ADMIN_EMAIL;

        const token = jwt.sign(
            {userId: user.id_user, email: user.email, isAdmin},
            process.env.JWT_SECRET,
            {expiresIn: '2h', algorithm: 'HS256'}
        );

        res.json({token, isAdmin});
    } catch (error) {
        console.error("Erreur Login:", error.message);
        res.status(500).json({error: "Erreur serveur"});
    }
});

// --- MIDDLEWARE DE PROTECTION ---

const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({error: "Accès refusé"});
    }

    jwt.verify(token, process.env.JWT_SECRET, {algorithms: ['HS256']}, (err, user) => {
        if (err) {
            return res.status(403).json({error: "Token invalide"});
        }
        req.user = user;
        next();
    });
};

const requireAdmin = (req, res, next) => {
    // Double vérification : JWT ET email en BDD
    if (!req.user.isAdmin || req.user.email !== ADMIN_EMAIL) {
        return res.status(403).json({error: "Accès réservé à l'administrateur"});
    }
    next();
};

// --- ROUTES MOTS DE PASSE ---

app.get('/api/passwords', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT * FROM passwords WHERE user_id = $1', [req.user.userId]
        );
        const decryptedRows = result.rows.map(row => ({
            ...row,
            password_value: decrypt(row.password_value)
        }));
        res.json(decryptedRows);
    } catch (error) {
        console.error("Erreur GET passwords:", error.message);
        res.status(500).json({error: "Erreur lors de la récupération"});
    }
});

app.post('/api/passwords', authenticateToken, async (req, res) => {
    const {site_name, username, password_value} = req.body;

    if (!site_name || !password_value) {
        return res.status(400).json({error: "site_name et password_value sont requis"});
    }
    if (String(site_name).length > 100 || String(username || '').length > 100) {
        return res.status(400).json({error: "Champs trop longs"});
    }

    try {
        const encryptedValue = encrypt(String(password_value));
        await pool.query(
            'INSERT INTO passwords (site_name, username, password_value, user_id) VALUES ($1, $2, $3, $4)',
            [String(site_name), String(username || ''), encryptedValue, req.user.userId]
        );
        res.json({message: "Enregistré"});
    } catch (err) {
        console.error("Erreur POST passwords:", err.message);
        res.status(500).json({error: "Erreur lors de l'enregistrement"});
    }
});

app.delete('/api/passwords/:id', authenticateToken, async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id)) {
        return res.status(400).json({error: "ID invalide"});
    }
    try {
        await pool.query(
            'DELETE FROM passwords WHERE id_password = $1 AND user_id = $2',
            [id, req.user.userId]
        );
        res.json({message: "Supprimé"});
    } catch (err) {
        res.status(500).json({error: "Erreur lors de la suppression"});
    }
});

app.delete('/api/auth/me', authenticateToken, async (req, res) => {
    try {
        await pool.query('DELETE FROM users WHERE id_user = $1', [req.user.userId]);
        res.json({message: "Compte supprimé"});
    } catch (err) {
        res.status(500).json({error: "Erreur lors de la suppression du compte"});
    }
});

// --- ROUTES ADMIN ---

app.get('/api/admin/users', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT id_user, email,
             (SELECT COUNT(*) FROM passwords WHERE user_id = users.id_user) as password_count
             FROM users ORDER BY id_user ASC`
        );
        res.json(result.rows);
    } catch (err) {
        console.error("Erreur GET admin/users:", err.message);
        res.status(500).json({error: "Erreur lors de la récupération des utilisateurs"});
    }
});

app.post('/api/admin/users', authenticateToken, requireAdmin, async (req, res) => {
    const {email, password} = req.body;

    if (!email || !password) {
        return res.status(400).json({error: "Email et mot de passe requis"});
    }
    if (!isValidEmail(email)) {
        return res.status(400).json({error: "Format d'email invalide"});
    }
    if (!isValidPassword(password)) {
        return res.status(400).json({error: "Le mot de passe doit faire entre 8 et 128 caractères"});
    }

    try {
        const passwordHash = await bcrypt.hash(password, 12);
        await pool.query(
            'INSERT INTO users (email, password_hash) VALUES ($1, $2)',
            [email.toLowerCase().trim(), passwordHash]
        );
        res.status(201).json({message: "Utilisateur créé avec succès"});
    } catch (err) {
        res.status(500).json({error: "Erreur : email déjà utilisé"});
    }
});

app.delete('/api/admin/users/:id', authenticateToken, requireAdmin, async (req, res) => {
    const userId = parseInt(req.params.id, 10);
    if (isNaN(userId)) {
        return res.status(400).json({error: "ID invalide"});
    }
    try {
        const result = await pool.query('SELECT email FROM users WHERE id_user = $1', [userId]);
        if (!result.rows[0]) {
            return res.status(404).json({error: "Utilisateur introuvable"});
        }
        if (result.rows[0].email === ADMIN_EMAIL) {
            return res.status(403).json({error: "Impossible de supprimer le compte admin"});
        }
        await pool.query('DELETE FROM users WHERE id_user = $1', [userId]);
        res.json({message: "Utilisateur supprimé"});
    } catch (err) {
        console.error("Erreur DELETE admin/users:", err.message);
        res.status(500).json({error: "Erreur lors de la suppression"});
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Safepass running on PORT:${PORT}`);
});