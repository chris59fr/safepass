// GESTION DE L'AUTHENTIFICATION
let USER_TOKEN = localStorage.getItem('safepass_token') || null;
let IS_ADMIN = false;

document.addEventListener('DOMContentLoaded', () => {
    if (USER_TOKEN) {
        try {
            const payload = JSON.parse(atob(USER_TOKEN.split('.')[1]));
            IS_ADMIN = payload.isAdmin || false;
        } catch (e) {
            IS_ADMIN = false;
        }
        showApp();
        displayVault();
        if (IS_ADMIN) {
            showAdminPanel();
            loadAdminUsers();
        }
    } else {
        showAuth();
    }
    setupEventListeners();
    applyStoredTheme();
});

// --- SÉCURITÉ : Échappement HTML pour prévenir le XSS ---
function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#x27;');
}

async function login(email, password) {
    const response = await fetch('/api/auth/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({email, password})
    });

    if (!response.ok) {
        alert("Mauvais email ou mot de passe.");
        return;
    }

    const data = await response.json();

    if (data.token) {
        localStorage.setItem('safepass_token', data.token);
        USER_TOKEN = data.token;
        IS_ADMIN = data.isAdmin || false;

        showApp();
        displayVault();

        if (IS_ADMIN) {
            showAdminPanel();
            loadAdminUsers();
        }
    }
}

// --- GÉNÉRATION MOT DE PASSE ---

function generateSecurePassword(length = 16) {
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+";
    let returnVal = "";
    const values = new Uint32Array(length);
    window.crypto.getRandomValues(values);
    for (let i = 0; i < length; i++) {
        returnVal += charset[values[i] % charset.length];
    }
    updateStrengthIndicator(returnVal);
    return returnVal;
}

function updateStrengthIndicator(pwd) {
    const passInput = document.getElementById('generatedPassword');
    const strength = pwd.length > 12 && /[!@#$%^&*]/.test(pwd) ? 'Strong' : 'Weak';
    passInput.style.border = strength === 'Strong' ? "3px solid #2eb82e" : "3px solid #ff4d4d";
}

// --- ÉCOUTEURS D'ÉVÉNEMENTS ---

function setupEventListeners() {
    const btnGenerate = document.getElementById('btnGenerate');
    const passInput = document.getElementById('generatedPassword');

    btnGenerate.addEventListener('click', () => {
        passInput.value = generateSecurePassword();
    });

    document.getElementById('btnSave').addEventListener('click', async () => {
        const data = {
            site_name: document.getElementById('siteName').value,
            username: document.getElementById('username').value,
            password_value: document.getElementById('generatedPassword').value
        };

        if (!data.site_name || !data.password_value || !data.username)
            return alert("Remplissez les champs !!");

        await fetch('/api/passwords', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${USER_TOKEN}`
            },
            body: JSON.stringify(data)
        });
        clearInputs();
        displayVault();
        alert("Données stockées avec succès");
    });

    document.getElementById('btnLogout').addEventListener('click', logout);

    document.getElementById('login').addEventListener('click', () => {
        const email = document.getElementById('loginEmail').value;
        const pwd = document.getElementById('loginPass').value;
        login(email, pwd);
    });

    document.getElementById('btnAdminCreate').addEventListener('click', async () => {
        const email = document.getElementById('adminNewEmail').value.trim();
        const password = document.getElementById('adminNewPassword').value.trim();

        if (!email || !password) return alert("Remplissez l'email et le mot de passe.");

        const response = await fetch('/api/admin/users', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${USER_TOKEN}`
            },
            body: JSON.stringify({email, password})
        });

        const data = await response.json();
        if (response.ok) {
            alert("✅ Utilisateur créé !");
            document.getElementById('adminNewEmail').value = '';
            document.getElementById('adminNewPassword').value = '';
            loadAdminUsers();
        } else {
            alert("❌ " + data.error);
        }
    });
}

// --- AFFICHAGE DU COFFRE ---
// SÉCURITÉ : On utilise textContent et setAttribute au lieu de innerHTML
// pour éviter toute injection XSS via les données de la BDD

async function displayVault() {
    const list = document.getElementById('credentialsList');
    list.innerHTML = "<p>Chargement du coffre...</p>";

    try {
        const response = await fetch('/api/passwords', {
            headers: {'Authorization': `Bearer ${USER_TOKEN}`}
        });
        const passwords = await response.json();
        list.innerHTML = "";

        if (passwords.length === 0) {
            list.innerHTML = "<p>Votre coffre est vide.</p>";
            return;
        }

        passwords.forEach(p => {
            const item = document.createElement('div');
            item.className = 'credential-item';

            // Header
            const header = document.createElement('div');
            header.className = 'credential-header';

            // Info (textContent = pas de XSS possible)
            const info = document.createElement('div');
            info.className = 'credential-info';
            const strong = document.createElement('strong');
            strong.textContent = p.site_name;       // ✅ textContent
            const small = document.createElement('small');
            small.textContent = p.username;          // ✅ textContent
            info.appendChild(strong);
            info.appendChild(small);

            // Actions
            const actions = document.createElement('div');
            actions.className = 'credential-actions';

            const btnToggle = document.createElement('button');
            btnToggle.className = 'btn-toggle-pass';
            btnToggle.title = 'Voir / Masquer';
            btnToggle.textContent = '👁️';
            btnToggle.addEventListener('click', () => togglePassword(btnToggle));

            const btnCopy = document.createElement('button');
            btnCopy.title = 'Copier';
            btnCopy.textContent = '📋';
            btnCopy.addEventListener('click', () => copyToClipboard(p.password_value)); // ✅ closure, pas d'inline

            const btnDelete = document.createElement('button');
            btnDelete.className = 'btn-danger';
            btnDelete.title = 'Supprimer';
            btnDelete.textContent = '🗑️';
            btnDelete.addEventListener('click', () => deleteEntry(p.id_password)); // ✅ closure

            actions.appendChild(btnToggle);
            actions.appendChild(btnCopy);
            actions.appendChild(btnDelete);

            header.appendChild(info);
            header.appendChild(actions);

            // Input mot de passe
            const input = document.createElement('input');
            input.type = 'password';
            input.id = `pass-${p.id_password}`;
            input.value = p.password_value;          // ✅ .value, pas innerHTML
            input.readOnly = true;

            item.appendChild(header);
            item.appendChild(input);
            list.appendChild(item);
        });
    } catch (error) {
        list.innerHTML = "<p style='color:red;'>Erreur lors du chargement.</p>";
    }
}

function togglePassword(btn) {
    const item = btn.closest('.credential-item');
    const input = item.querySelector('input[type="password"], input[type="text"]');
    if (!input) return;
    if (input.type === 'password') {
        input.type = 'text';
        btn.textContent = '🙈';
    } else {
        input.type = 'password';
        btn.textContent = '👁️';
    }
}

// --- ADMIN : LISTE UTILISATEURS ---
// SÉCURITÉ : même approche DOM API pour éviter XSS sur les emails

async function loadAdminUsers() {
    const list = document.getElementById('adminUsersList');
    list.innerHTML = "<p>Chargement...</p>";

    try {
        const response = await fetch('/api/admin/users', {
            headers: {'Authorization': `Bearer ${USER_TOKEN}`}
        });
        const users = await response.json();
        list.innerHTML = "";

        if (users.length === 0) {
            list.innerHTML = "<p>Aucun utilisateur.</p>";
            return;
        }

        users.forEach(u => {
            const item = document.createElement('div');
            item.className = 'admin-user-item';

            const infoDiv = document.createElement('div');
            infoDiv.className = 'admin-user-info';

            const emailSpan = document.createElement('span');
            emailSpan.className = 'admin-user-email';
            emailSpan.textContent = u.email;         // ✅ textContent

            const isAdminUser = u.email === 'admin@safepass.com';
            if (isAdminUser) {
                const badge = document.createElement('span');
                badge.className = 'badge-admin';
                badge.textContent = 'ADMIN';
                emailSpan.appendChild(badge);
            }

            const countSpan = document.createElement('span');
            countSpan.className = 'admin-user-count';
            countSpan.textContent = `${u.password_count} mot(s) de passe`; // ✅ textContent

            infoDiv.appendChild(emailSpan);
            infoDiv.appendChild(countSpan);
            item.appendChild(infoDiv);

            if (!isAdminUser) {
                const btnDel = document.createElement('button');
                btnDel.className = 'btn-danger';
                btnDel.textContent = '🗑️ Supprimer';
                btnDel.addEventListener('click', () => adminDeleteUser(u.id_user, u.email)); // ✅ closure
                item.appendChild(btnDel);
            }

            list.appendChild(item);
        });
    } catch (err) {
        list.innerHTML = "<p style='color:red;'>Erreur de chargement.</p>";
    }
}

async function adminDeleteUser(id, email) {
    if (!confirm(`Supprimer l'utilisateur "${escapeHtml(email)}" et tous ses mots de passe ?`)) return;

    const response = await fetch(`/api/admin/users/${id}`, {
        method: 'DELETE',
        headers: {'Authorization': `Bearer ${USER_TOKEN}`}
    });

    const data = await response.json();
    if (response.ok) {
        alert("✅ Utilisateur supprimé.");
        loadAdminUsers();
    } else {
        alert("❌ " + data.error);
    }
}

// --- UTILITAIRES ---

async function deleteEntry(id) {
    if (!confirm("Supprimer cet accès ?")) return;
    const response = await fetch(`/api/passwords/${id}`, {
        method: 'DELETE',
        headers: {'Authorization': `Bearer ${USER_TOKEN}`}
    });
    if (response.ok) displayVault();
}

function copyToClipboard(text) {
    navigator.clipboard.writeText(text);
    alert("Mot de passe copié !");
}

function clearInputs() {
    document.getElementById('siteName').value = "";
    document.getElementById('username').value = "";
    document.getElementById('generatedPassword').value = "";
}

// --- AFFICHAGE DES SECTIONS ---

function logout() {
    localStorage.removeItem('safepass_token');
    localStorage.removeItem('safepass_theme');
    USER_TOKEN = null;
    IS_ADMIN = false;
    document.getElementById('btnLogout').style.display = 'none';
    document.getElementById('loginEmail').value = '';
    document.getElementById('loginPass').value = '';
    showAuth();
}

function showApp() {
    document.getElementById('btnLogout').style.display = 'block';
    document.getElementById('auth-section').style.display = 'none';
    document.querySelectorAll('section:not(#auth-section):not(#admin-section)').forEach(s => {
        s.style.display = 'block';
    });
}

function showAdminPanel() {
    document.getElementById('admin-section').style.display = 'block';
}

function showAuth() {
    document.getElementById('auth-section').style.display = 'block';
    document.querySelectorAll('section:not(#auth-section)').forEach(s => {
        s.style.display = 'none';
    });
}

// --- DARK MODE ---

function applyStoredTheme() {
    const savedTheme = localStorage.getItem('safepass_theme');
    const darkModeToggle = document.getElementById('darkModeToggle');
    if (savedTheme === 'dark') {
        document.body.classList.add('dark-mode');
        darkModeToggle.textContent = '☀️';
    } else {
        document.body.classList.remove('dark-mode');
        darkModeToggle.textContent = '🌙';
    }
}

const darkModeToggle = document.getElementById('darkModeToggle');
darkModeToggle.addEventListener('click', () => {
    document.body.classList.toggle('dark-mode');
    const isDarkMode = document.body.classList.contains('dark-mode');
    localStorage.setItem('safepass_theme', isDarkMode ? 'dark' : 'light');
    darkModeToggle.textContent = isDarkMode ? '☀️' : '🌙';
});