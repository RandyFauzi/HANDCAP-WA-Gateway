const { default: makeWASocket, useMultiFileAuthState, DisconnectReason } = require('@whiskeysockets/baileys');
const pino = require('pino');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const axios = require('axios');

const SESSION_DIR = process.env.SESSION_DIR || './sessions';

// Ensure the sessions directory exists with secure permissions (chmod 0700)
if (!fs.existsSync(SESSION_DIR)) {
  try {
    fs.mkdirSync(SESSION_DIR, { recursive: true, mode: 0o700 });
    console.log(`Created sessions root directory: ${SESSION_DIR} with secure permissions.`);
  } catch (err) {
    console.error('Error creating sessions root directory:', err.message);
  }
} else {
  try {
    fs.chmodSync(SESSION_DIR, 0o700);
  } catch (err) {
    // Gracefully handle Windows OS where chmod is not supported
  }
}

// Active sessions registry & concurrency guards
const sessions = new Map();
const initializingSessions = new Set();

// Global Socket.io reference (set once from index.js, persists across reconnects)
let globalIo = null;

/**
 * Set the global Socket.io instance — call this once from index.js at startup
 * @param {object} ioInstance - Socket.io server instance
 */
function setGlobalIo(ioInstance) {
  globalIo = ioInstance;
}

/**
 * Resolve clean sessionId and external tenantId for webhook payloads
 */
async function resolveSessionWebhookMeta(sessionId) {
  const ownerId = parseInt(String(sessionId).split('_')[0], 10);
  const rawSlug = String(sessionId).replace(/^\d+_/, '');
  const tenantMatch = rawSlug.match(/^t(\d+)_(.+)$/);
  let externalTenantId = null;
  const cleanSession = tenantMatch ? tenantMatch[2] : rawSlug;

  if (tenantMatch) {
    try {
      const db = require('./db');
      const tenant = await db.getTenantByInternalId(parseInt(tenantMatch[1], 10));
      if (tenant) externalTenantId = tenant.external_tenant_id;
    } catch (e) {}
  }

  return { ownerId, sessionId: cleanSession, tenantId: externalTenantId };
}

/**
 * Dispatch signed webhook to workspace endpoints + legacy ONFIX_WEBHOOK_URL
 */
async function dispatchWebhook(userId, eventType, payload) {
  try {
    const db = require('./db');
    const endpoints = await db.getActiveWebhookEndpointsForEvent(userId, eventType);
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const rawBody = JSON.stringify({ event: eventType, timestamp, data: payload });

    for (const ep of endpoints) {
      const signature = crypto
        .createHmac('sha256', ep.secret)
        .update(`${timestamp}.${rawBody}`)
        .digest('hex');

      axios.post(ep.url, rawBody, {
        headers: {
          'Content-Type': 'application/json',
          'X-Handcap-Event': eventType,
          'X-Handcap-Timestamp': timestamp,
          'X-Handcap-Signature': `sha256=${signature}`
        },
        timeout: 5000
      }).then(res => {
        db.logWebhookDelivery(ep.id, userId, eventType, payload, 'delivered', res.status, null);
      }).catch(err => {
        const statusCode = err.response?.status || null;
        db.logWebhookDelivery(ep.id, userId, eventType, payload, 'failed', statusCode, err.message);
      });
    }
  } catch (err) {
    console.error(`[Webhook] Dispatch error for user ${userId}:`, err.message);
  }
}

/**
 * Trigger webhook notification on logout (workspace webhooks + legacy ONFIX_WEBHOOK_URL)
 */
async function sendWebhookNotification(sessionId, status) {
  const meta = await resolveSessionWebhookMeta(sessionId);
  const payload = {
    sessionId: meta.sessionId,
    tenantId: meta.tenantId,
    status,
    message: `WhatsApp session '${meta.sessionId}' has been logged out and requires scanning QR code.`,
    timestamp: new Date().toISOString()
  };

  if (Number.isFinite(meta.ownerId)) {
    dispatchWebhook(meta.ownerId, 'session.update', payload);
  }

  const webhookUrl = process.env.ONFIX_WEBHOOK_URL;
  if (!webhookUrl) return;

  const url = require('url');
  let parsedUrl;
  try {
    parsedUrl = new url.URL(webhookUrl);
  } catch (e) {
    console.error(`[Webhook: ${sessionId}] Invalid ONFIX_WEBHOOK_URL:`, webhookUrl);
    return;
  }

  const data = JSON.stringify({ event: 'session_update', ...payload });
  const protocol = parsedUrl.protocol === 'https:' ? require('https') : require('http');
  const req = protocol.request({
    hostname: parsedUrl.hostname,
    port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
    path: parsedUrl.pathname + parsedUrl.search,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(data)
    },
    timeout: 5000
  }, (res) => {
    console.log(`[Webhook: ${sessionId}] Notification sent to ONFIX. Status code: ${res.statusCode}`);
  });

  req.on('error', (err) => {
    console.error(`[Webhook: ${sessionId}] Failed to send notification to ONFIX:`, err.message);
  });

  req.write(data);
  req.end();
}

/**
 * Get the status of all active sessions
 * @returns {Array<{id: string, status: string, qr: string|null}>}
 */
function getAllSessionsStatus() {
  const list = [];
  for (const [id, data] of sessions.entries()) {
    list.push({
      id: id,
      status: data.status,
      qr: data.qr
    });
  }
  return list;
}

/**
 * Initializes a WhatsApp session by ID
 * @param {string} sessionId 
 * @param {object} io - Socket.io instance
 * @returns {Promise<object>} session details
 */
async function initSession(sessionId, io = null, forceRestart = false) {
  // Always prefer global io (persists across reconnects even when no user is logged in)
  const effectiveIo = globalIo || io;

  // Prevent concurrent initialization race conditions
  if (initializingSessions.has(sessionId)) {
    console.log(`[SessionManager] Init already in progress for ${sessionId}, skipping duplicate.`);
    return sessions.get(sessionId);
  }

  // If session already exists, manage transition
  if (sessions.has(sessionId) && !forceRestart) {
    const existing = sessions.get(sessionId);
    if (effectiveIo) existing.io = effectiveIo;
    if (existing.status === 'connected') {
      if (effectiveIo) effectiveIo.to(sessionId).emit('status', { status: 'connected', sessionId: sessionId.replace(/^\d+_/, '') });
      return existing;
    }
    if (existing.status === 'connecting' || existing.status === 'qr') {
      return existing;
    }
  }

  initializingSessions.add(sessionId);
  try {
    console.log(`[SessionManager] Initializing session: ${sessionId}`);
    const sessionPath = path.join(SESSION_DIR, sessionId);

    // Clean up previous socket/timers on restart
    if (sessions.has(sessionId)) {
      const prev = sessions.get(sessionId);
      if (prev.pingInterval) {
        clearInterval(prev.pingInterval);
        prev.pingInterval = null;
      }
      if (prev.reconnectTimer) {
        clearTimeout(prev.reconnectTimer);
        prev.reconnectTimer = null;
      }
      if (prev.socket) {
        try {
          prev.socket.ev.removeAllListeners();
          prev.socket.end();
        } catch (e) {}
      }
    }

    // Secure subfolder permissions
    if (!fs.existsSync(sessionPath)) {
      fs.mkdirSync(sessionPath, { recursive: true, mode: 0o700 });
    } else {
      try {
        fs.chmodSync(sessionPath, 0o700);
      } catch (e) {}
    }

    // Load auth state from multi-file storage
    const { state, saveCreds } = await useMultiFileAuthState(sessionPath);

    // Fetch the latest WhatsApp Web version to avoid 405 Method Not Allowed error
    let version = [2, 3000, 1017531287]; // Fallback version
    try {
      const { fetchLatestBaileysVersion } = require('@whiskeysockets/baileys');
      const latestVersion = await fetchLatestBaileysVersion();
      if (latestVersion && latestVersion.version) {
        version = latestVersion.version;
        console.log(`[SessionManager: ${sessionId}] Fetched latest WA Web version: ${version.join('.')}`);
      }
    } catch (err) {
      console.warn(`[SessionManager: ${sessionId}] Failed to fetch latest WA Web version, using fallback:`, err.message);
    }

    // Configure WASocket with custom settings
    const socket = makeWASocket({
      auth: state,
      version,
      printQRInTerminal: false,
      logger: pino({ level: 'silent' }),
      browser: ['HANDCAP API Gateway', 'Chrome', '1.0.0']
    });

    const sessionData = {
      id: sessionId,
      socket,
      status: 'connecting',
      qr: null,
      reconnectCount: sessions.get(sessionId)?.reconnectCount || 0,
      queue: sessions.get(sessionId)?.queue || [], // preserve any queued messages
      isProcessing: false,
      pingInterval: null,
      reconnectTimer: null,
      io: effectiveIo // use global io, not per-socket io
    };

    sessions.set(sessionId, sessionData);

  // Emit status helper — always uses globalIo + syncs wa_sessions in MySQL
  const emitStatus = (status, extra = {}) => {
    sessionData.status = status;
    const ownerUserId = parseInt(String(sessionId).split('_')[0], 10);
    if (Number.isFinite(ownerUserId)) {
      const db = require('./db');
      const rawSlug = String(sessionId).replace(/^\d+_/, '');
      const tenantMatch = rawSlug.match(/^t(\d+)_(.+)$/);
      const tenantId = tenantMatch ? parseInt(tenantMatch[1], 10) : null;
      const sessionSlug = tenantMatch ? tenantMatch[2] : rawSlug;
      const connectedPhone = socket?.user?.id ? String(socket.user.id).split(':')[0].split('@')[0] : null;
      db.upsertWaSession({
        ownerUserId,
        tenantId,
        sessionKey: sessionId,
        sessionSlug,
        status,
        phoneNumber: connectedPhone
      });
    }

    const ioRef = globalIo || io;
    if (ioRef) {
      const userId = sessionId.split('_')[0];
      const userSessionId = sessionId.replace(`${userId}_`, '');
      ioRef.to(sessionId).emit('status', { status, sessionId: userSessionId, ...extra });
      const userSessions = getAllSessionsStatus()
        .filter(s => s.id.startsWith(`${userId}_`))
        .map(s => ({
          id: s.id.replace(`${userId}_`, ''),
          status: s.status,
          qr: s.qr
        }));
      ioRef.to(`user_${userId}`).emit('all-sessions', userSessions);
    }
  };

  // Listen for credential updates to save to the filesystem
  socket.ev.on('creds.update', saveCreds);

  // Monitor incoming and outgoing chat messages in real-time
  socket.ev.on('messages.upsert', async (m) => {
    if (m.type !== 'notify') return;
    const db = require('./db');
    for (const msg of m.messages) {
      try {
        if (!msg.key || !msg.key.remoteJid) continue;
        if (msg.key.remoteJid === 'status@broadcast') continue;

        // ALWAYS use the original remoteJid for replies (avoid LID JIDs like 169999xxx)
        const originalJid = msg.key.remoteJid;
        const altJid = msg.key.remoteJidAlt;
        
        // Log JID details for debugging
        console.log(`[JID Debug] remoteJid=${originalJid} | remoteJidAlt=${altJid || 'none'}`);
        
        if (originalJid.endsWith('@g.us') || originalJid.endsWith('@newsletter')) continue;
        if (originalJid.endsWith('@lid') && altJid && (altJid.endsWith('@g.us') || altJid.endsWith('@newsletter'))) continue;

        // Determine the correct JID to send replies:
        // If remoteJid is a LID (@lid), use remoteJidAlt (the real phone JID) for replies
        // Otherwise, use remoteJid directly
        let replyJid;
        if (originalJid.endsWith('@lid') && altJid && altJid.endsWith('@s.whatsapp.net')) {
          replyJid = altJid;
          console.log(`[JID Debug] Using altJid for reply: ${replyJid}`);
        } else {
          replyJid = originalJid;
          console.log(`[JID Debug] Using originalJid for reply: ${replyJid}`);
        }

        // Use phone number for DB storage and display (strip @domain part)
        const phone = replyJid.split('@')[0];
        const text = msg.message?.conversation || 
                     msg.message?.extendedTextMessage?.text || 
                     msg.message?.imageMessage?.caption || 
                     '';
        
        if (!text) continue;

        const fromMe = msg.key.fromMe || false;
        const msgId = msg.key.id;

        // Save message to DB (non-critical: if fails, still process AI reply)
        try {
          await db.saveChatMessage(sessionId, msgId, phone, text, fromMe);
        } catch (dbErr) {
          console.error(`[SessionManager] Failed to save message to DB (continuing anyway):`, dbErr.message);
        }

        // Broadcast to client dashboard in real-time (user specific room)
        if (io) {
          const userId = sessionId.split('_')[0];
          const userSessionId = sessionId.replace(`${userId}_`, '');
          io.to(`user_${userId}`).emit('new-message', {
            sessionId: userSessionId,
            msgId,
            phone,
            message: text,
            fromMe,
            created_at: new Date()
          });
        }

        // If it's an incoming message (not from me), dispatch message.inbound webhook & forward to Gemini AI Hub
        if (!fromMe) {
          console.log(`[SessionManager: ${sessionId}] Incoming msg from ${phone} (replyJid: ${replyJid}): "${text.substring(0, 50)}"`);
          resolveSessionWebhookMeta(sessionId).then(meta => {
            if (Number.isFinite(meta.ownerId)) {
              dispatchWebhook(meta.ownerId, 'message.inbound', {
                sessionId: meta.sessionId,
                tenantId: meta.tenantId,
                msgId,
                from: phone,
                message: text,
                timestamp: new Date().toISOString()
              });
            }
          }).catch(() => {});

          const aiHubService = require('./aiHubService');
          // Pass replyJid (the correct phone JID, not LID) so AI Hub replies to the right number
          aiHubService.handleIncomingMessage(sessionId, phone, text, socket, io, replyJid).catch(err => {
            console.error(`[AI Hub] Error processing message from ${phone}:`, err.message);
          });
        }
      } catch (err) {
        console.error(`[SessionManager: ${sessionId}] Unexpected error in messages.upsert handler:`, err.message);
      }
    }
  });


  // Monitor connection updates
  socket.ev.on('connection.update', async (update) => {
    const { connection, lastDisconnect, qr } = update;

    if (qr) {
      sessionData.qr = qr;
      try {
        const QRCode = require('qrcode');
        sessionData.qrDataUrl = await QRCode.toDataURL(qr, { margin: 2, width: 320 });
      } catch (qrErr) {
        sessionData.qrDataUrl = null;
      }
      emitStatus('qr', { qr, qrDataUrl: sessionData.qrDataUrl });
      console.log(`[SessionManager: ${sessionId}] QR Code received. Scan via Web Dashboard or External API.`);

      const meta = await resolveSessionWebhookMeta(sessionId);
      if (Number.isFinite(meta.ownerId)) {
        dispatchWebhook(meta.ownerId, 'session.update', {
          sessionId: meta.sessionId,
          tenantId: meta.tenantId,
          status: 'qr',
          qr,
          qrDataUrl: sessionData.qrDataUrl,
          timestamp: new Date().toISOString()
        });
      }

      try {
        const qrcodeTerminal = require('qrcode-terminal');
        qrcodeTerminal.generate(qr, { small: true });
      } catch (err) {
        console.error('Failed to print QR in terminal:', err.message);
      }
    }

    if (connection === 'connecting') {
      emitStatus('connecting');
      console.log(`[SessionManager: ${sessionId}] Connecting...`);
    }

    if (connection === 'open') {
      sessionData.qr = null;
      sessionData.qrDataUrl = null;
      sessionData.reconnectCount = 0;
      const connectedPhone = socket?.user?.id ? String(socket.user.id).split(':')[0].split('@')[0] : null;
      sessionData.phoneNumber = connectedPhone;
      emitStatus('connected');
      console.log(`[SessionManager: ${sessionId}] Connected successfully!`);

      const meta = await resolveSessionWebhookMeta(sessionId);
      if (Number.isFinite(meta.ownerId)) {
        dispatchWebhook(meta.ownerId, 'session.update', {
          sessionId: meta.sessionId,
          tenantId: meta.tenantId,
          phoneNumber: connectedPhone,
          status: 'connected',
          timestamp: new Date().toISOString()
        });
      }

      // Start keep-alive ping frame interval
      if (!sessionData.pingInterval) {
        sessionData.pingInterval = setInterval(async () => {
          if (sessionData.status === 'connected') {
            try {
              console.log(`[SessionManager: ${sessionId}] Sending keep-alive ping...`);
              if (typeof socket.sendPing === 'function') {
                await socket.sendPing();
              } else {
                await socket.query({
                  tag: 'iq',
                  attrs: {
                    to: '@s.whatsapp.net',
                    type: 'get',
                    xmlns: 'w:g2',
                  },
                  content: []
                });
              }
            } catch (err) {
              console.warn(`[SessionManager: ${sessionId}] Keep-alive ping failed:`, err.message);
            }
          }
        }, 30000);
      }

      // Recover any persistent jobs from MySQL & process queue
      recoverPendingJobs(sessionId).then(() => {
        return processQueue(sessionId);
      }).catch(err => {
        console.error(`[SessionManager: ${sessionId}] Queue recovery/processing error on connection open:`, err.message);
      });
    }

    if (connection === 'close') {
      sessionData.qr = null;
      if (sessionData.pingInterval) {
        clearInterval(sessionData.pingInterval);
        sessionData.pingInterval = null;
      }

      const statusCode = lastDisconnect?.error?.output?.statusCode;

      // True logout = DisconnectReason.loggedOut (401) OR 403 (banned) OR 419 (policy violation)
      const isLoggedOut = statusCode === DisconnectReason.loggedOut ||
                         statusCode === 403 ||
                         statusCode === 419;
      const shouldReconnect = !isLoggedOut;

      console.log(`[SessionManager: ${sessionId}] Connection closed. StatusCode: ${statusCode}. ShouldReconnect: ${shouldReconnect}`);

      if (shouldReconnect) {
        emitStatus('connecting');

        // Immediate reconnect if Baileys requests restart, otherwise exponential back-off
        let delay = 1000;
        if (statusCode !== DisconnectReason.restartRequired) {
          delay = Math.min(60000, Math.pow(2, sessionData.reconnectCount) * 5000);
          sessionData.reconnectCount++;
        } else {
          sessionData.reconnectCount = 0;
        }

        console.log(`[SessionManager: ${sessionId}] Reconnecting in ${delay}ms (Attempt #${sessionData.reconnectCount})...`);

        if (sessionData.reconnectTimer) {
          clearTimeout(sessionData.reconnectTimer);
        }
        sessionData.reconnectTimer = setTimeout(async () => {
          sessionData.reconnectTimer = null;
          if (!sessions.has(sessionId)) return; // Session was deleted while waiting
          try {
            await initSession(sessionId, globalIo || io, true);
          } catch (err) {
            console.error(`[SessionManager: ${sessionId}] Auto-reconnect failed:`, err.message);
          }
        }, delay);
      } else {
        // Truly logged out — clear credentials and notify
        emitStatus('disconnected');
        console.log(`[SessionManager: ${sessionId}] Permanently logged out (status ${statusCode}). Clearing credentials.`);

        try {
          sendWebhookNotification(sessionId, 'logged_out');
        } catch (webhookErr) {
          console.error(`[SessionManager: ${sessionId}] Webhook trigger failed:`, webhookErr.message);
        }

        sessions.delete(sessionId);

        try {
          fs.rmSync(sessionPath, { recursive: true, force: true });
        } catch (err) {
          console.error(`[SessionManager: ${sessionId}] Error purging credentials directory:`, err.message);
        }
      }
    }
  });

    return sessionData;
  } finally {
    initializingSessions.delete(sessionId);
  }
}

/**
 * Format phone number to international standard (default to 62 if Indonesian local format)
 * @param {string} phone 
 * @returns {string} digits-only phone number in international format
 */
function formatPhoneNumber(phone) {
  let cleaned = phone.replace(/[^0-9]/g, '');
  
  if (cleaned.startsWith('0')) {
    cleaned = '62' + cleaned.slice(1);
  } else if (cleaned.startsWith('8')) {
    cleaned = '62' + cleaned;
  }
  
  return cleaned;
}

/**
 * Recover pending/interrupted persistent jobs from MySQL into session queue
 */
async function recoverPendingJobs(sessionId) {
  const session = sessions.get(sessionId);
  if (!session) return;
  try {
    const db = require('./db');
    const pendingJobs = await db.getPendingMessageJobs(sessionId);
    if (pendingJobs.length === 0) return;

    const existingJobIds = new Set(session.queue.map(item => item.jobId).filter(Boolean));
    let recovered = 0;

    for (const job of pendingJobs) {
      if (existingJobIds.has(job.id)) continue;
      const formattedPhone = formatPhoneNumber(job.recipient);
      session.queue.push({
        jobId: job.id,
        cleanPhone: `${formattedPhone}@s.whatsapp.net`,
        message: job.message,
        mediaUrl: job.media_url || null,
        mediaType: job.media_type || null,
        priority: job.priority || 'normal',
        resolve: () => {},
        reject: () => {},
        fakeMsgId: job.id,
        resolved: true,
        skipChatHistory: false
      });
      recovered++;
    }
    if (recovered > 0) {
      console.log(`[SessionManager: ${sessionId}] Recovered ${recovered} pending persistent job(s) from MySQL.`);
    }
  } catch (err) {
    console.error(`[SessionManager: ${sessionId}] Failed to recover pending jobs:`, err.message);
  }
}

/**
 * Processes the message queue sequentially for a specific session.
 * Mimics human-like typing states and adds safe rate-limiting delays.
 * @param {string} sessionId 
 */
async function processQueue(sessionId) {
  const session = sessions.get(sessionId);
  if (!session) return;

  if (session.status !== 'connected') {
    console.log(`[SessionManager: ${sessionId}] Cannot process queue because session status is '${session.status}'.`);
    return;
  }

  if (session.isProcessing) return;
  session.isProcessing = true;

  console.log(`[SessionManager: ${sessionId}] Started processing message queue (${session.queue.length} in queue).`);
  const db = require('./db');
  const userId = parseInt(String(sessionId).split('_')[0], 10);

  while (session.queue.length > 0) {
    if (session.status !== 'connected') {
      console.log(`[SessionManager: ${sessionId}] Pausing queue processing - session disconnected.`);
      break;
    }

    const task = session.queue.shift();
    const { jobId, cleanPhone, message, mediaUrl, mediaType, priority, resolve, reject, fakeMsgId, skipChatHistory } = task;
    const phoneOnly = cleanPhone.split('@')[0];

    if (jobId) {
      await db.updateMessageJobStatus(jobId, 'processing', null, null, true);
    }

    let sentMessage = null;
    let sendSucceeded = false;

    try {
      // 1. Simulate human typing (non-fatal if presence update fails)
      try {
        await session.socket.sendPresenceUpdate('composing', cleanPhone);
        const typingDelay = priority === 'high'
          ? Math.floor(Math.random() * 500) + 500
          : Math.floor(Math.random() * 1000) + 1000;
        await new Promise(r => setTimeout(r, typingDelay));
      } catch (presenceErr) {}

      // 2. Build payload (text or media + caption) & send via Baileys
      let waPayload;
      if (mediaUrl) {
        let mediaBuffer;
        let detectedMime = 'image/jpeg';
        try {
          const mediaRes = await axios.get(mediaUrl, {
            responseType: 'arraybuffer',
            timeout: 15000,
            maxContentLength: 16 * 1024 * 1024
          });
          mediaBuffer = Buffer.from(mediaRes.data);
          if (mediaRes.headers && mediaRes.headers['content-type']) {
            detectedMime = mediaRes.headers['content-type'].split(';')[0].trim();
          }
        } catch (dlErr) {
          throw new Error(`Failed to download mediaUrl (${mediaUrl}): ${dlErr.message}`);
        }

        if (mediaType === 'document') {
          let fileName = 'document';
          try {
            const urlPath = new URL(mediaUrl).pathname;
            const base = path.basename(urlPath);
            if (base) fileName = base;
          } catch (e) {}
          waPayload = {
            document: mediaBuffer,
            mimetype: detectedMime || 'application/octet-stream',
            fileName,
            caption: message || ''
          };
        } else {
          waPayload = {
            image: mediaBuffer,
            caption: message || ''
          };
        }
      } else {
        waPayload = { text: message };
      }

      sentMessage = await session.socket.sendMessage(cleanPhone, waPayload);
      sendSucceeded = true;

      try {
        await session.socket.sendPresenceUpdate('paused', cleanPhone);
      } catch (e) {}

      const realMsgId = sentMessage?.key?.id || null;
      const finalJobStatus = realMsgId ? 'sent' : 'unknown';

      console.log(`[SessionManager: ${sessionId}] Message ${finalJobStatus} to ${cleanPhone}. MsgId: ${realMsgId}`);

      if (jobId) {
        await db.updateMessageJobStatus(jobId, finalJobStatus, realMsgId, null, false);
      }

      if (fakeMsgId && realMsgId) {
        await db.updateMessageStatus(fakeMsgId, realMsgId, finalJobStatus);
      }

      // Save outgoing message to chat history unless redacted (e.g. password reset link)
      if (!skipChatHistory && realMsgId) {
        try {
          await db.saveChatMessage(sessionId, realMsgId, phoneOnly, message, true);
        } catch (chatErr) {
          console.warn(`[SessionManager: ${sessionId}] Failed to save chat history:`, chatErr.message);
        }
      }

      // Broadcast outgoing message to dashboard UI
      if (session.io && !skipChatHistory && realMsgId) {
        const userSessionId = sessionId.replace(`${userId}_`, '');
        session.io.to(`user_${userId}`).emit('new-message', {
          sessionId: userSessionId,
          msgId: realMsgId,
          phone: phoneOnly,
          message: message,
          fromMe: true,
          created_at: new Date()
        });
      }

      if (Number.isFinite(userId)) {
        resolveSessionWebhookMeta(sessionId).then(meta => {
          dispatchWebhook(meta.ownerId, 'message.status', {
            jobId: jobId || null,
            msgId: realMsgId,
            recipient: phoneOnly,
            status: finalJobStatus,
            sessionId: meta.sessionId,
            tenantId: meta.tenantId
          });
        }).catch(() => {});
      }

      if (!task.resolved) {
        task.resolved = true;
        resolve(sentMessage);
      }
    } catch (err) {
      if (sendSucceeded) {
        // Provider already accepted the message; do not report failure
        if (!task.resolved) {
          task.resolved = true;
          resolve(sentMessage);
        }
      } else {
        console.error(`[SessionManager: ${sessionId}] Failed to send queued message to ${cleanPhone}:`, err.message);
        try {
          await session.socket.sendPresenceUpdate('paused', cleanPhone);
        } catch (e) {}

        if (jobId) {
          await db.updateMessageJobStatus(jobId, 'failed', null, err.message, false);
        }
        if (fakeMsgId) {
          await db.updateMessageStatus(fakeMsgId, 'FAILED_' + Date.now(), 'failed');
        }
        if (Number.isFinite(userId)) {
          resolveSessionWebhookMeta(sessionId).then(meta => {
            dispatchWebhook(meta.ownerId, 'message.status', {
              jobId: jobId || null,
              recipient: phoneOnly,
              status: 'failed',
              error: err.message,
              sessionId: meta.sessionId,
              tenantId: meta.tenantId
            });
          }).catch(() => {});
        }

        if (!task.resolved) {
          task.resolved = true;
          reject(err);
        }
      }
    }

    // 3. Post-send cool-down delay (500ms-1s for high priority OTP; 1.5s-4s for normal promo/notifications)
    if (session.queue.length > 0) {
      const nextTask = session.queue[0];
      const useShortCooldown = priority === 'high' || (nextTask && nextTask.priority === 'high');
      const cooldownDelay = useShortCooldown
        ? Math.floor(Math.random() * 500) + 500
        : Math.floor(Math.random() * 2500) + 1500;
      await new Promise(r => setTimeout(r, cooldownDelay));
    }
  }

  session.isProcessing = false;
  console.log(`[SessionManager: ${sessionId}] Finished processing message queue.`);
}

/**
 * Send text message using specific session (Persisted to MySQL + Rate-limit Queue)
 * @param {string} sessionId 
 * @param {string} phone 
 * @param {string} message 
 * @param {string} priority - 'high' | 'normal'
 * @param {object} options - { idempotencyKey, skipChatHistory, asyncQueue }
 * @returns {Promise<object>}
 */
async function sendMessage(sessionId, phone, message, priority = 'normal', options = {}) {
  const session = sessions.get(sessionId);
  if (!session) {
    throw new Error(`Session '${sessionId}' not found. Please connect the session first.`);
  }

  const isConnecting = session.status === 'connecting' || session.status === 'qr';
  if (session.status !== 'connected' && !isConnecting) {
    throw new Error(`Session '${sessionId}' is not connected. Current status: ${session.status}`);
  }

  const formattedPhone = formatPhoneNumber(phone);
  const cleanPhone = `${formattedPhone}@s.whatsapp.net`;
  const userId = parseInt(String(sessionId).split('_')[0], 10);
  const db = require('./db');

  let jobId = 'JOB_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex');
  if (Number.isFinite(userId)) {
    try {
      const rawSlug = String(sessionId).replace(/^\d+_/, '');
      const tenantMatch = rawSlug.match(/^t(\d+)_(.+)$/);
      const resolvedTenantId = options.tenantId || (tenantMatch ? parseInt(tenantMatch[1], 10) : null);
      const { job, deduplicated } = await db.createMessageJob({
        id: jobId,
        userId,
        tenantId: resolvedTenantId,
        sessionId,
        recipient: formattedPhone,
        message: options.skipChatHistory ? '[REDACTED_SENSITIVE_MESSAGE]' : message,
        mediaUrl: options.mediaUrl || null,
        mediaType: options.mediaType || null,
        priority,
        idempotencyKey: options.idempotencyKey || null
      });
      if (deduplicated) {
        return {
          jobId: job.id,
          key: { id: job.provider_msg_id || job.id },
          status: job.status,
          deduplicated: true,
          job
        };
      }
      jobId = job.id;
    } catch (dbErr) {
      console.warn(`[SessionManager: ${sessionId}] Failed to persist message job:`, dbErr.message);
    }
  }

  return new Promise((resolve, reject) => {
    const fakeMsgId = (isConnecting || options.asyncQueue) ? jobId : null;
    const queueItem = {
      jobId,
      cleanPhone,
      message,
      mediaUrl: options.mediaUrl || null,
      mediaType: options.mediaType || null,
      priority,
      resolve,
      reject,
      fakeMsgId,
      resolved: false,
      skipChatHistory: !!options.skipChatHistory
    };

    if (priority === 'high') {
      // Insert after existing high-priority items so high-priority stays FIFO and ahead of normal promo items
      const firstNormalIdx = session.queue.findIndex(item => item.priority !== 'high');
      if (firstNormalIdx === -1) {
        session.queue.push(queueItem);
      } else {
        session.queue.splice(firstNormalIdx, 0, queueItem);
      }
    } else {
      session.queue.push(queueItem);
    }

    if (session.status === 'connected') {
      processQueue(sessionId).catch(err => {
        console.error(`[SessionManager: ${sessionId}] Queue error:`, err.message);
      });
    }

    if (isConnecting || options.asyncQueue) {
      queueItem.resolved = true;
      resolve({
        jobId,
        key: { id: jobId },
        status: 'queued'
      });
    }
  });
}

/**
 * Gracefully logout and destroy a session
 */
async function deleteSession(sessionId, io = null) {
  const session = sessions.get(sessionId);
  if (session) {
    if (session.pingInterval) {
      clearInterval(session.pingInterval);
      session.pingInterval = null;
    }
    if (session.reconnectTimer) {
      clearTimeout(session.reconnectTimer);
      session.reconnectTimer = null;
    }
    try {
      await session.socket.logout();
    } catch (e) {
      try {
        session.socket.end();
      } catch (err) {}
    }
    sessions.delete(sessionId);
  }

  const sessionPath = path.join(SESSION_DIR, sessionId);
  if (fs.existsSync(sessionPath)) {
    try {
      fs.rmSync(sessionPath, { recursive: true, force: true });
    } catch (err) {
      console.error(`Error deleting session folder for ${sessionId}:`, err.message);
    }
  }

  try {
    const db = require('./db');
    await db.deleteWaSessionRecord(sessionId);
  } catch (e) {}

  const ioRef = globalIo || io;
  if (ioRef) {
    const userId = sessionId.split('_')[0];
    const userSessionId = sessionId.replace(`${userId}_`, '');
    ioRef.to(sessionId).emit('status', { status: 'disconnected', sessionId: userSessionId });
    const userSessions = getAllSessionsStatus()
      .filter(s => s.id.startsWith(`${userId}_`))
      .map(s => ({
        id: s.id.replace(`${userId}_`, ''),
        status: s.status,
        qr: s.qr
      }));
    ioRef.to(`user_${userId}`).emit('all-sessions', userSessions);
  }
}

/**
 * Gracefully close all active sockets and timers on process shutdown
 */
async function shutdownAllSessions() {
  for (const [sessionId, session] of sessions.entries()) {
    if (session.pingInterval) {
      clearInterval(session.pingInterval);
      session.pingInterval = null;
    }
    if (session.reconnectTimer) {
      clearTimeout(session.reconnectTimer);
      session.reconnectTimer = null;
    }
    try {
      session.socket.end();
    } catch (e) {}
    console.log(`[SessionManager] Closed session ${sessionId} for shutdown.`);
  }
}

/**
 * Auto-load existing sessions from disk on startup
 */
async function autoLoadSessions(io = null) {
  if (!fs.existsSync(SESSION_DIR)) return;

  try {
    const files = fs.readdirSync(SESSION_DIR);
    let loadedAny = false;

    for (const file of files) {
      const fullPath = path.join(SESSION_DIR, file);
      if (fs.statSync(fullPath).isDirectory()) {
        const credsExist = fs.existsSync(path.join(fullPath, 'creds.json'));
        if (credsExist) {
          if (!/^\d+_.+$/.test(file)) {
            console.warn(`[SessionManager] Skipping folder "${file}" as it does not follow the required "userId_sessionName" pattern.`);
            continue;
          }
          loadedAny = true;
          console.log(`[SessionManager] Auto-loading existing session folder: ${file}`);
          initSession(file, io).catch((err) => {
            console.error(`[SessionManager] Auto-load failed for ${file}:`, err.message);
          });
        }
      }
    }

    if (!loadedAny) {
      console.log('[SessionManager] No saved sessions found. Initializing default session (User 1).');
      initSession('1_default', io).catch((err) => {
        console.error('[SessionManager] Auto-init "1_default" session failed:', err.message);
      });
    }
  } catch (err) {
    console.error('[SessionManager] Error scanning sessions root folder:', err.message);
  }
}

module.exports = {
  initSession,
  deleteSession,
  sendMessage,
  autoLoadSessions,
  getAllSessionsStatus,
  formatPhoneNumber,
  setGlobalIo,
  shutdownAllSessions,
  dispatchWebhook,
  sessions
};
