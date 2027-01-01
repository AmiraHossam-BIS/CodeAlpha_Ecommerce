const express = require('express');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const DB_FILE = path.join(__dirname, 'db.json');
const SEED = {
  users: [], sessions: {}, orders: [],
  products: [
    { id: 1, name: 'Wireless Headphones', price: 49.99, stock: 15, icon: '🎧', description: 'Over-ear headphones with 20 hours of battery life.' },
    { id: 2, name: 'Smart Watch', price: 89.5, stock: 8, icon: '⌚', description: 'Fitness tracking, heart-rate monitor and notifications.' },
    { id: 3, name: 'Backpack', price: 35, stock: 20, icon: '🎒', description: 'Water-resistant 25L backpack with a laptop sleeve.' },
    { id: 4, name: 'Coffee Mug', price: 12, stock: 50, icon: '☕', description: 'Ceramic 350ml mug, dishwasher safe.' }
  ]
};

const loadDB = () => {
  if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify(SEED, null, 2));
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
};
const saveDB = db => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));

function auth(req, res, next) {
  const db = loadDB();
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const user = db.users.find(u => u.id === db.sessions[token]);
  if (!user) return res.status(401).json({ error: 'Please log in first' });
  req.user = { id: user.id, name: user.name, email: user.email };
  next();
}

// Products
app.get('/api/products', (req, res) => res.json(loadDB().products));
app.get('/api/products/:id', (req, res) => {
  const p = loadDB().products.find(p => p.id === Number(req.params.id));
  p ? res.json(p) : res.status(404).json({ error: 'Product not found' });
});

// Auth
function issueToken(db, userId) {
  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = userId;
  return token;
}

app.post('/api/auth/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 6)
    return res.status(400).json({ error: 'Name, email and a password of 6+ characters are required' });
  const db = loadDB();
  if (db.users.some(u => u.email === email.toLowerCase()))
    return res.status(409).json({ error: 'Email already registered' });
  const user = { id: Date.now(), name, email: email.toLowerCase(), password: await bcrypt.hash(password, 10) };
  db.users.push(user);
  const token = issueToken(db, user.id);
  saveDB(db);
  res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const db = loadDB();
  const user = db.users.find(u => u.email === (email || '').toLowerCase());
  if (!user || !(await bcrypt.compare(password || '', user.password)))
    return res.status(401).json({ error: 'Wrong email or password' });
  const token = issueToken(db, user.id);
  saveDB(db);
  res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
});

app.get('/api/auth/me', auth, (req, res) => res.json(req.user));

// Orders
app.post('/api/orders', auth, (req, res) => {
  const { items, address } = req.body;
  if (!Array.isArray(items) || !items.length || !address)
    return res.status(400).json({ error: 'Cart is empty or address is missing' });

  const db = loadDB();
  let total = 0;
  const lines = [];
  for (const { productId, qty } of items) {
    const product = db.products.find(p => p.id === productId);
    if (!product) return res.status(400).json({ error: `Product ${productId} not found` });
    if (!Number.isInteger(qty) || qty < 1 || qty > product.stock)
      return res.status(400).json({ error: `Not enough stock for ${product.name}` });
    product.stock -= qty;
    total += product.price * qty;
    lines.push({ productId, name: product.name, price: product.price, qty });
  }
  const order = {
    id: Date.now(), userId: req.user.id, items: lines, total: +total.toFixed(2),
    address, status: 'processing', createdAt: new Date().toISOString()
  };
  db.orders.push(order);
  saveDB(db);
  res.status(201).json(order);
});

app.get('/api/orders', auth, (req, res) =>
  res.json(loadDB().orders.filter(o => o.userId === req.user.id).reverse()));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Shop running at http://localhost:${PORT}`));
