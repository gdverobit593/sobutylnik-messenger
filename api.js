const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const { Server } = require('socket.io');
const http = require('http');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const corsOriginRaw = process.env.CORS_ORIGIN || '*';
const corsOriginList = corsOriginRaw
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const corsOrigin = corsOriginList.length === 1 ? corsOriginList[0] : corsOriginList;
const io = new Server(server, {
  cors: {
    origin: corsOrigin,
    methods: ["GET", "POST"]
  }
});

// Middleware
app.use(cors({ origin: corsOrigin }));
app.use(express.json());

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

function getTelegramBotToken() {
  return process.env.TELEGRAM_BOT_TOKEN;
}

function telegramApiBase() {
  const token = getTelegramBotToken();
  if (!token) {
    throw new Error('TELEGRAM_BOT_TOKEN is not configured');
  }
  return `https://api.telegram.org/bot${token}`;
}

function verifyTelegramLoginPayload(payload) {
  const token = getTelegramBotToken();
  if (!token) return false;
  if (!payload || typeof payload !== 'object') return false;
  const { hash, ...rest } = payload;
  if (!hash) return false;

  const dataCheckString = Object.keys(rest)
    .sort()
    .map((k) => `${k}=${rest[k]}`)
    .join('\n');

  const secretKey = crypto.createHash('sha256').update(token).digest();
  const hmac = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');
  return hmac === hash;
}

app.get('/tg/health', (_req, res) => {
  res.json({ ok: true });
});

app.get('/tg/updates', async (req, res) => {
  try {
    const offset = req.query.offset ? Number(req.query.offset) : 0;
    const limit = req.query.limit ? Number(req.query.limit) : 100;

    const url = new URL(`${telegramApiBase()}/getUpdates`);
    url.searchParams.set('offset', String(Number.isFinite(offset) ? offset : 0));
    url.searchParams.set('limit', String(Number.isFinite(limit) ? limit : 100));

    const tgRes = await fetch(url);
    const data = await tgRes.json();
    if (!data.ok) {
      return res.status(500).json({ error: data.description || 'Telegram API error' });
    }
    return res.json({ ok: true, result: data.result || [] });
  } catch (err) {
    return res.status(500).json({ error: err?.message || 'Telegram proxy error' });
  }
});

app.post('/tg/send', async (req, res) => {
  try {
    const { text, user, chatId } = req.body || {};
    if (!text || typeof text !== 'string' || !text.trim()) {
      return res.status(400).json({ error: 'Text is required' });
    }

    if (!verifyTelegramLoginPayload(user)) {
      return res.status(401).json({ error: 'Telegram auth required' });
    }

    const targetChatId = chatId || process.env.TELEGRAM_CHAT_ID;
    if (!targetChatId) {
      return res.status(400).json({ error: 'TELEGRAM_CHAT_ID is not configured' });
    }

    const prefix = user?.username ? `@${user.username}` : (user?.first_name || 'User');
    const composed = `${prefix}: ${text.trim()}`;

    const url = new URL(`${telegramApiBase()}/sendMessage`);
    url.searchParams.set('chat_id', String(targetChatId));
    url.searchParams.set('text', composed);

    const tgRes = await fetch(url);
    const data = await tgRes.json();
    if (!data.ok) {
      return res.status(500).json({ error: data.description || 'Telegram send failed' });
    }

    return res.json({ ok: true, result: data.result });
  } catch (err) {
    return res.status(500).json({ error: err?.message || 'Telegram proxy error' });
  }
});

// Database
const dbPath = process.env.DB_PATH || './messenger.db';
const db = new sqlite3.Database(dbPath);

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';

// Initialize database
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE,
    password TEXT NOT NULL,
    bio TEXT,
    is_admin INTEGER DEFAULT 0,
    is_verified INTEGER DEFAULT 0,
    is_blocked INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id INTEGER NOT NULL,
    receiver_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (sender_id) REFERENCES users (id),
    FOREIGN KEY (receiver_id) REFERENCES users (id)
  )`);

  // Create admin user if not exists
  const adminPassword = bcrypt.hashSync('sawru', 10);
  db.run(`INSERT OR IGNORE INTO users (username, password, is_admin, is_verified) VALUES (?, ?, 1, 1)`, 
         ['admin', adminPassword]);
});

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid token' });
    }
    req.user = user;
    next();
  });
};

// Routes
app.post('/register', async (req, res) => {
  try {
    const { username, email, password, bio } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    
    db.run(
      'INSERT INTO users (username, email, password, bio) VALUES (?, ?, ?, ?)',
      [username, email, hashedPassword, bio],
      function(err) {
        if (err) {
          if (err.message.includes('UNIQUE constraint failed')) {
            return res.status(400).json({ error: 'Username or email already exists' });
          }
          return res.status(500).json({ error: 'Database error' });
        }

        const token = jwt.sign({ id: this.lastID, username }, JWT_SECRET);
        res.status(201).json({
          token,
          user: { id: this.lastID, username, email, bio, is_admin: 0, is_verified: 0 }
        });
      }
    );
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    db.get(
      'SELECT * FROM users WHERE username = ?',
      [username],
      async (err, user) => {
        if (err) {
          return res.status(500).json({ error: 'Database error' });
        }

        if (!user || !await bcrypt.compare(password, user.password)) {
          return res.status(401).json({ error: 'Invalid credentials' });
        }

        if (user.is_blocked) {
          return res.status(403).json({ error: 'Account is blocked' });
        }

        const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET);
        res.json({
          token,
          user: {
            id: user.id,
            username: user.username,
            email: user.email,
            bio: user.bio,
            is_admin: user.is_admin,
            is_verified: user.is_verified
          }
        });
      }
    );
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/profile', authenticateToken, (req, res) => {
  db.get(
    'SELECT id, username, email, bio, is_admin, is_verified, created_at FROM users WHERE id = ?',
    [req.user.id],
    (err, user) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      res.json({ user });
    }
  );
});

app.get('/users', authenticateToken, (req, res) => {
  db.all(
    'SELECT id, username, email, bio, is_admin, is_verified, is_blocked, created_at FROM users WHERE id != ?',
    [req.user.id],
    (err, users) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      res.json({ users });
    }
  );
});

app.get('/messages/:userId', authenticateToken, (req, res) => {
  const currentUserId = req.user.id;
  const userId = req.params.userId;

  if (currentUserId.toString() === userId.toString()) {
    return res.status(403).json({ error: 'Cannot access your own messages' });
  }

  db.all(
    'SELECT * FROM messages WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?) ORDER BY created_at ASC',
    [currentUserId, userId, userId, currentUserId],
    (err, messages) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      res.json(messages);
    }
  );
});

app.post('/messages', authenticateToken, (req, res) => {
  const { receiver_id, content } = req.body;
  const sender_id = req.user.id;

  if (!receiver_id || !content) {
    return res.status(400).json({ error: 'Receiver ID and content are required' });
  }

  if (sender_id.toString() === receiver_id.toString()) {
    return res.status(400).json({ error: 'Cannot send message to yourself' });
  }

  db.run(
    'INSERT INTO messages (sender_id, receiver_id, content) VALUES (?, ?, ?)',
    [sender_id, receiver_id, content],
    function(err) {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }

      const message = {
        id: this.lastID,
        sender_id,
        receiver_id,
        content,
        created_at: new Date().toISOString()
      };

      res.status(201).json(message);
    }
  );
});

// Socket.IO connection
io.on('connection', (socket) => {
  console.log('User connected:', socket.id);

  socket.on('join', (userId) => {
    socket.userId = userId;
    socket.join(userId);
    console.log(`User ${userId} joined room`);
  });

  socket.on('send_message', (data) => {
    const { receiver_id, content } = data;
    const sender_id = socket.userId;

    if (sender_id.toString() === receiver_id.toString()) {
      return socket.emit('error', { message: 'Cannot send message to yourself' });
    }

    db.run(
      'INSERT INTO messages (sender_id, receiver_id, content) VALUES (?, ?, ?)',
      [sender_id, receiver_id, content],
      function(err) {
        if (err) {
          return socket.emit('error', { message: 'Failed to save message' });
        }

        const message = {
          id: this.lastID,
          sender_id,
          receiver_id,
          content,
          created_at: new Date().toISOString()
        };

        io.to(receiver_id).emit('new_message', message);
        socket.emit('message_sent', message);
      }
    );
  });

  socket.on('disconnect', () => {
    console.log('User disconnected:', socket.id);
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

module.exports = app;
