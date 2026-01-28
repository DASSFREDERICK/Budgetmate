const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const db = require('./database');
const app = express();

app.set('view engine', 'ejs');
app.use(express.urlencoded({ extended: true }));
app.use(session({
    secret: 'budgetmate_secure_2026',
    resave: false,
    saveUninitialized: false
}));

// --- MIDDLEWARE ---
const checkAuth = (req, res, next) => {
    if (req.session.userId) return next();
    res.redirect('/login');
};

const checkAdmin = (req, res, next) => {
    if (req.session.userId && req.session.role === 'admin') return next();
    res.status(403).send("Access Denied: Admins Only");
};

const logAction = (userId, action, details) => {
    db.prepare('INSERT INTO audit_logs (user_id, action, details) VALUES (?, ?, ?)').run(userId, action, details);
};

// --- AUTH ---
app.get('/', (req, res) => res.redirect('/dashboard'));
app.get('/login', (req, res) => res.render('login', { error: null }));
app.get('/register', (req, res) => res.render('register', { error: null }));

app.post('/register', async (req, res) => {
    const { full_name, email, username, password, dob, gender, contact } = req.body;
    try {
        const hash = await bcrypt.hash(password, 10);
        const newUserId = db.transaction(() => {
            const info = db.prepare('INSERT INTO users (full_name, email, username, password, date_of_birth, gender, contact_number) VALUES (?, ?, ?, ?, ?, ?, ?)').run(full_name, email, username, hash, dob, gender, contact);
            const id = info.lastInsertRowid;
            
            const defaultCats = [
                { n: 'Salary', t: 'income' }, { n: 'Business', t: 'income' }, { n: 'Investment', t: 'income' },
                { n: 'Food', t: 'expense' }, { n: 'Transport', t: 'expense' }, { n: 'Utilities', t: 'expense' },
                { n: 'Charity', t: 'expense' }, { n: 'Shopping', t: 'expense' }, { n: 'Others', t: 'expense' }
            ];
            const stmt = db.prepare('INSERT INTO categories (user_id, name, type) VALUES (?, ?, ?)');
            for (const c of defaultCats) stmt.run(id, c.n, c.t);
            return id;
        })();
        logAction(newUserId, 'REGISTER', 'New user registered');
        res.redirect('/login');
    } catch (e) { res.render('register', { error: "Username/Email already exists." }); }
});

app.post('/login', async (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(req.body.username);
    if (user && await bcrypt.compare(req.body.password, user.password)) {
        req.session.userId = user.id;
        req.session.username = user.username;
        req.session.role = user.role;
        logAction(user.id, 'LOGIN', 'Successful login');
        res.redirect('/dashboard');
    } else { res.render('login', { error: "Invalid credentials." }); }
});

// --- DASHBOARD ---
app.get('/dashboard', checkAuth, (req, res) => {
    const userId = req.session.userId;
    const { category, month } = req.query;

    let q = 'SELECT t.*, c.name as cat_name FROM transactions t LEFT JOIN categories c ON t.category_id = c.id WHERE t.user_id = ?';
    let p = [userId];
    if (category) { q += ' AND t.category_id = ?'; p.push(category); }
    if (month) { q += " AND strftime('%Y-%m', t.date) = ?"; p.push(month); }
    
    const transactions = db.prepare(q + ' ORDER BY date DESC').all(...p);
    const categories = db.prepare('SELECT * FROM categories WHERE user_id = ?').all(userId);
    const budgetStatus = db.prepare(`
        SELECT c.name, b.budget_limit, (SELECT SUM(amount) FROM transactions WHERE category_id = b.category_id AND type='expense' AND user_id = b.user_id) as spent
        FROM budgets b JOIN categories c ON b.category_id = c.id WHERE b.user_id = ?
    `).all(userId);

    let inc = 0, exp = 0;
    const totals = {};
    transactions.forEach(t => {
        if (t.type === 'income') inc += t.amount;
        else { exp += t.amount; totals[t.cat_name || 'Other'] = (totals[t.cat_name || 'Other'] || 0) + t.amount; }
    });

    res.render('dashboard', {
        user: req.session.username, role: req.session.role,
        transactions, categories, budgetStatus,
        balance: (inc - exp).toFixed(2), income: inc.toFixed(2), expenses: exp.toFixed(2),
        catLabels: JSON.stringify(Object.keys(totals)), catValues: JSON.stringify(Object.values(totals)),
        selCat: category, selMonth: month
    });
});

app.post('/add-transaction', checkAuth, (req, res) => {
    db.prepare('INSERT INTO transactions (user_id, type, amount, category_id, date, description) VALUES (?, ?, ?, ?, ?, ?)')
      .run(req.session.userId, req.body.type, req.body.amount, req.body.category_id, req.body.date, req.body.description);
    res.redirect('/dashboard');
});

app.post('/set-budget', checkAuth, (req, res) => {
    db.prepare('DELETE FROM budgets WHERE user_id = ? AND category_id = ?').run(req.session.userId, req.body.category_id);
    db.prepare('INSERT INTO budgets (user_id, category_id, budget_limit) VALUES (?, ?, ?)').run(req.session.userId, req.body.category_id, req.body.limit);
    res.redirect('/dashboard');
});

app.get('/export', checkAuth, (req, res) => {
    const rows = db.prepare('SELECT date, description, type, amount FROM transactions WHERE user_id = ?').all(req.session.userId);
    let csv = "Date,Description,Type,Amount\n" + rows.map(r => `${r.date},${r.description},${r.type},${r.amount}`).join("\n");
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename=budgetmate_report.csv');
    res.send(csv);
});

// --- PROFILE ---
app.get('/profile', checkAuth, (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
    res.render('profile', { user, success: null });
});

app.post('/profile', checkAuth, async (req, res) => {
    const { full_name, email, contact, password } = req.body;
    if (password) {
        const hash = await bcrypt.hash(password, 10);
        db.prepare('UPDATE users SET full_name=?, email=?, contact_number=?, password=? WHERE id=?').run(full_name, email, contact, hash, req.session.userId);
    } else {
        db.prepare('UPDATE users SET full_name=?, email=?, contact_number=? WHERE id=?').run(full_name, email, contact, req.session.userId);
    }
    res.render('profile', { user: db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId), success: "Profile Updated!" });
});

// --- ADMIN ---
app.get('/admin', checkAuth, checkAdmin, (req, res) => {
    const allUsers = db.prepare('SELECT id, full_name, username, email, role FROM users').all();
    const logs = db.prepare('SELECT a.*, u.username FROM audit_logs a JOIN users u ON a.user_id = u.id ORDER BY timestamp DESC').all();
    res.render('admin', { allUsers, logs });
});

app.post('/admin/delete-user/:id', checkAuth, checkAdmin, (req, res) => {
    db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
    res.redirect('/admin');
});

app.post('/delete-transaction/:id', checkAuth, (req, res) => {
    db.prepare('DELETE FROM transactions WHERE id = ? AND user_id = ?').run(req.params.id, req.session.userId);
    res.redirect('/dashboard');
});

app.get('/logout', (req, res) => { req.session.destroy(); res.redirect('/login'); });

app.listen(5500, () => console.log('🚀 http://localhost:5500'));