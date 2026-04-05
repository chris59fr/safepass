const crypto = require('crypto');

// On récupère la clé secrète du .env
const secret = process.env.ENCRYPTION_KEY || 'cle_par_defaut_temporaire';

// FORCE la clé à faire exactement 32 octets (256 bits) via un hash
const key = crypto.createHash('sha256').update(String(secret)).digest();

const algorithm = 'aes-256-cbc';
const ivLength = 16;

function encrypt(text) {
    const iv = crypto.randomBytes(ivLength);
    // On utilise la variable 'key' (qui fait maintenant 32 octets)
    const cipher = crypto.createCipheriv(algorithm, key, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return iv.toString('hex') + ':' + encrypted;
}

function decrypt(text) {
    const textParts = text.split(':');
    const iv = Buffer.from(textParts.shift(), 'hex');
    const encryptedText = Buffer.from(textParts.join(':'), 'hex');
    const decipher = crypto.createDecipheriv(algorithm, key, iv);
    let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
}

module.exports = { encrypt, decrypt };