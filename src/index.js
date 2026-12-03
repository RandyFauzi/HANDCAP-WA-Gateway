const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const sessionManager = require('./sessionManager');
const apiRoutes = require('./routes/api');
const db = require('./db');

const app = express();

global.dbError = null;
app.use((req, res, next) => {
  if (req.path === '/api/v1/health') return next();
  if (global.dbError) {
    if (req.path.startsWith('/api/')) {
      return res.status(503).json({
        status: 'error',
        message: 'Service Unavailable: Database connection is not ready.'
      });
    }
    res.status(503).send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Service Unavailable | HANDCAP</title>
        <style>
          body { font-family: 'Inter', sans-serif; background-color: #f8fafc; color: #1e293b; display: flex; flex-direction: column; align-items: center; justify-content: center; height: 100vh; margin: 0; padding: 20px; text-align: center; }
          .container { background: white; padding: 32px; border-radius: 12px; border: 1px solid #e2e8f0; box-shadow: 0 4px 12px rgba(0,0,0,0.06); max-width: 520px; width: 100%; }
          h1 { margin-top: 0; color: #dc2626; font-size: 1.4rem; }
          p { line-height: 1.6; color: #475569; font-size: 0.92rem; }
        </style>
      </head>
      <body>
        <div class="container">
          <h1>Database Connection Unavailable</h1>
          <p>The HANDCAP Gateway cannot serve requests because the MySQL database is unreachable. Please verify your <code>.env</code> database configuration and restart the service.</p>
        </div>
      </body>
      </html>
    `);
    return;
  }
  next();
});

const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  }
});

// Configure Middlewares
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Serve Static Front-end Dashboard
app.use(express.static(path.join(__dirname, 'public')));

// Save Socket.io reference in express app instance
app.set('socketio', io);

// Register global io in sessionManager — persists across all reconnects
sessionManager.setGlobalIo(io);

// Mount API routes (v1 & v2)
app.use('/api/v1', apiRoutes);
app.use('/api/v2', apiRoutes);

const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET || 'supersecretjwtkey';
if (!process.env.JWT_SECRET) {
  console.warn('[SECURITY WARNING] JWT_SECRET is not set in .env! Using fallback key. Set a strong JWT_SECRET in production.');
}

// Socket.io Authentication Middleware
io.use((socket, next) => {
  const token = socket.handshake.auth?.token || socket.handshake.query?.token;
  if (!token) {
    return next(new Error('Authentication error: Token is required'));
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    socket.userId = decoded.userId;
    socket.userEmail = decoded.email;
    next();
  } catch (err) {
    return next(new Error('Authentication error: Invalid or expired token'));
  }
});

// Socket.io Real-time Event Handling
io.on('connection', (socket) => {
  console.log(`[Socket] Client connected & authenticated: ${socket.id} (User: ${socket.userId})`);
  
  // Join the user-specific room for isolated events
  socket.join(`user_${socket.userId}`);

  // Broadcast user-scoped active sessions list
  const userSessions = sessionManager.getAllSessionsStatus()
    .filter(s => s.id.startsWith(`${socket.userId}_`))
    .map(s => ({
      id: s.id.replace(`${socket.userId}_`, ''),
      status: s.status,
      qr: s.qr
    }));
  socket.emit('all-sessions', userSessions);

  // Broadcast user-scoped campaigns list
  db.getCampaigns(socket.userId).then(campaigns => {
    const cleanCampaigns = campaigns.map(c => ({
      ...c,
      session_id: c.session_id.replace(`${socket.userId}_`, '')
    }));
    socket.emit('all-campaigns', cleanCampaigns);
  }).catch(err => {
    console.error(`[Socket: User ${socket.userId}] Failed to fetch campaigns for client:`, err.message);
  });

  // Handle client joining a session room
  socket.on('join-session', ({ sessionId }) => {
    if (!sessionId) return;
    const prefixedSessionId = `${socket.userId}_${sessionId}`;
    socket.join(prefixedSessionId);
    console.log(`[Socket] Client ${socket.id} joined session room: ${prefixedSessionId}`);

    // Instantly report status back to client
    const session = sessionManager.sessions.get(prefixedSessionId);
    if (session) {
      socket.emit('status', {
        sessionId: sessionId,
        status: session.status,
        qr: session.qr
      });
    } else {
      socket.emit('status', {
        sessionId: sessionId,
        status: 'disconnected',
        qr: null
      });
    }
  });

  // Handle manual session initialization from dashboard
  socket.on('init-session', async ({ sessionId }) => {
    if (!sessionId) return;
    const cleanSessionId = sessionId.replace(/[^a-zA-Z0-9_\-]/g, '');
    const prefixedSessionId = `${socket.userId}_${cleanSessionId}`;
    try {
      await sessionManager.initSession(prefixedSessionId, io, true);
    } catch (err) {
      console.error(`[Socket] Init error for ${prefixedSessionId}:`, err.message);
      socket.emit('session-error', { sessionId: cleanSessionId, message: err.message });
    }
  });

  // Handle session termination/logout from dashboard
  socket.on('delete-session', async ({ sessionId }) => {
    if (!sessionId) return;
    const cleanSessionId = sessionId.replace(/[^a-zA-Z0-9_\-]/g, '');
    const prefixedSessionId = `${socket.userId}_${cleanSessionId}`;
    try {
      await sessionManager.deleteSession(prefixedSessionId, io);
    } catch (err) {
      console.error(`[Socket] Delete error for ${prefixedSessionId}:`, err.message);
      socket.emit('session-error', { sessionId: cleanSessionId, message: err.message });
    }
  });

  socket.on('disconnect', () => {
    console.log(`[Socket] Client disconnected: ${socket.id}`);
  });
});

// Start the HTTP and WebSocket Server
const PORT = process.env.PORT || 3000;

(async () => {
  try {
    await db.connectDb();
  } catch (err) {
    console.error('FATAL:', err.message);
    global.dbError = err.message;
  }

  server.listen(PORT, () => {
    console.log(`===================================================`);
    console.log(`  HANDCAP WhatsApp API Gateway listening on port ${PORT}`);
    console.log(`  Dashboard URL: http://localhost:${PORT}`);
    console.log(`===================================================`);

    // Auto-load pre-existing WhatsApp sessions on startup (non-blocking)
    if (!global.dbError) {
      sessionManager.autoLoadSessions(io);
    }
  });
})();

// Graceful shutdown
async function gracefulShutdown(signal) {
  console.log(`${signal} received. Shutting down gracefully...`);
  try {
    await sessionManager.shutdownAllSessions();
  } catch (e) {}
  io.close();
  server.close(async () => {
    await db.closeDb();
    console.log('Process terminated cleanly.');
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
