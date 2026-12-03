const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const sessionManager = require('../sessionManager');
const db = require('../db');

const JWT_SECRET = process.env.JWT_SECRET || 'supersecretjwtkey';

/**
 * Bearer Token authentication middleware supporting:
 * 1. JWT (Dashboard Client Session)
 * 2. API Key (External Website integrations)
 * 3. Global API Key (Only if explicitly set in process.env.API_KEY)
 */
const authenticate = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      status: 'error',
      message: 'Unauthorized: Bearer token is required in the Authorization header.'
    });
  }

  const token = authHeader.split(' ')[1];

  // 1. Try to verify as JWT (Dashboard User)
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const dbUser = await db.getUserById(decoded.userId);
    if (!dbUser || dbUser.is_active === 0) {
      return res.status(401).json({
        status: 'error',
        message: 'Unauthorized: Account is inactive or no longer exists.'
      });
    }
    req.user = { id: dbUser.id, email: dbUser.email, role: dbUser.role || 'user' };
    req.authType = 'jwt';
    return next();
  } catch (err) {
    // Fail silently to try next auth method
  }

  // 2. Try to verify as custom generated API Key
  try {
    const user = await db.verifyApiKey(token);
    if (user) {
      req.user = { id: user.id, email: user.email, role: user.role || 'user', scopes: user.scopes || '' };
      req.authType = 'api_key';
      return next();
    }
  } catch (err) {
    console.error('[Auth Middleware] Custom API Key error:', err.message);
  }

  // 3. Legacy fallback ONLY if API_KEY is explicitly configured in environment
  if (process.env.API_KEY && token === process.env.API_KEY) {
    req.user = { id: 1, email: process.env.ADMIN_EMAIL || 'randyfauzi24@gmail.com', role: 'admin' };
    req.authType = 'legacy_global';
    return next();
  }

  return res.status(401).json({
    status: 'error',
    message: 'Unauthorized: Invalid or expired token.'
  });
};

// In-memory rate limiter stores
const messageRateLimits = new Map();
const authRateLimits = new Map();

/**
 * Auth endpoint rate limiter (15 attempts per 15 minutes per IP)
 */
const authRateLimiter = (req, res, next) => {
  const ip = req.ip || req.headers['x-forwarded-for'] || 'unknown';
  const now = Date.now();
  const limit = 15;
  const windowMs = 15 * 60 * 1000;

  const entry = authRateLimits.get(ip);
  if (!entry || now > entry.resetTime) {
    authRateLimits.set(ip, { count: 1, resetTime: now + windowMs });
    return next();
  }
  if (entry.count >= limit) {
    return res.status(429).json({
      status: 'error',
      message: 'Too many authentication attempts. Please try again later.'
    });
  }
  entry.count++;
  next();
};

/**
 * GET /api/v1/health
 * Liveness & readiness check
 */
router.get('/health', (req, res) => {
  const dbStatus = db.getStatus();
  const activeSessions = sessionManager.getAllSessionsStatus();
  const connectedCount = activeSessions.filter(s => s.status === 'connected').length;
  const healthy = dbStatus.connected;

  return res.status(healthy ? 200 : 503).json({
    status: healthy ? 'ok' : 'degraded',
    uptimeSeconds: Math.floor(process.uptime()),
    database: dbStatus.connected ? 'connected' : 'disconnected',
    sessions: {
      total: activeSessions.length,
      connected: connectedCount
    }
  });
});

/**
 * Resolve optional SaaS Tenant Context from X-Tenant-Id header or tenantId param.
 * Auto-provisions tenant record on first use and blocks suspended tenants.
 */
const resolveTenantContext = async (req, res, next) => {
  const rawTenantId = req.headers['x-tenant-id'] || req.body?.tenantId || req.query?.tenantId;
  if (!rawTenantId) {
    req.tenant = null;
    return next();
  }

  const cleanTenantId = String(rawTenantId).trim();
  if (!/^[a-zA-Z0-9_\-]{1,64}$/.test(cleanTenantId)) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: Invalid tenantId / X-Tenant-Id format (1-64 alphanumeric, hyphens, underscores).'
    });
  }

  try {
    const tenant = await db.resolveOrCreateTenant(req.user.id, cleanTenantId);
    if (tenant.status === 'suspended') {
      return res.status(403).json({
        status: 'error',
        message: `Forbidden: Tenant '${cleanTenantId}' is currently suspended.`
      });
    }
    req.tenant = tenant;
    next();
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
};

/**
 * Compute internal sessionKey & cleanSlug scoped by user and optional SaaS tenant.
 */
function resolveScopedSession(req, rawSession = 'default') {
  const cleanSlug = String(rawSession || 'default').replace(/[^a-zA-Z0-9_\-]/g, '');
  if (!cleanSlug) return null;
  const sessionKey = req.tenant
    ? `${req.user.id}_t${req.tenant.id}_${cleanSlug}`
    : `${req.user.id}_${cleanSlug}`;
  return { cleanSlug, sessionKey };
}

/**
 * Message sending rate limiter middleware (per-tenant when X-Tenant-Id is present, else per-user)
 */
const messageRateLimiter = (req, res, next) => {
  if (!req.user || !req.user.id) {
    return next();
  }
  const bucketKey = req.tenant ? `t_${req.tenant.id}` : `u_${req.user.id}`;
  const limit = req.tenant ? (req.tenant.rate_limit_per_min || 120) : 120;
  const now = Date.now();
  const windowMs = 60000;

  if (!messageRateLimits.has(bucketKey)) {
    messageRateLimits.set(bucketKey, { count: 1, resetTime: now + windowMs });
    return next();
  }

  const limitData = messageRateLimits.get(bucketKey);
  if (now > limitData.resetTime) {
    limitData.count = 1;
    limitData.resetTime = now + windowMs;
    return next();
  }

  if (limitData.count >= limit) {
    return res.status(429).json({
      status: 'error',
      message: `Too Many Requests: Rate limit exceeded. Maximum is ${limit} messages per minute.`
    });
  }

  limitData.count++;
  next();
};

/**
 * POST /api/v1/send-message
 * Sends a WhatsApp message using user/tenant-scoped session.
 */
router.post('/send-message', authenticate, resolveTenantContext, messageRateLimiter, async (req, res) => {
  const { phone, message, session, priority, otp } = req.body;
  const scoped = resolveScopedSession(req, session || 'default');
  if (!scoped) {
    return res.status(400).json({ status: 'error', message: 'Bad Request: Invalid session name.' });
  }
  const sessionId = scoped.sessionKey;

  // Request validation
  if (!phone || typeof phone !== 'string') {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "phone" parameter is required and must be a string.'
    });
  }

  if (!message || typeof message !== 'string') {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "message" parameter is required and must be a string.'
    });
  }

  // Clean & Format phone number (convert local format e.g. 08... to international 628...)
  const cleanPhone = sessionManager.formatPhoneNumber(phone);
  if (cleanPhone.length < 8) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: Invalid phone number format. Must contain at least 8 digits.'
    });
  }

  try {
    const priorityLevel = (priority === 'high' || otp === true) ? 'high' : 'normal';
    // Send message via queue (using user-prefixed sessionId)
    const result = await sessionManager.sendMessage(sessionId, cleanPhone, message, priorityLevel);
    const msgId = result?.key?.id || 'UNKNOWN';
    const isQueued = result?.status === 'queued';

    // Log details to Database
    await db.logMessage(sessionId, msgId, cleanPhone, message, isQueued ? 'queued' : 'sent');

    return res.status(200).json({
      status: 'success',
      message: isQueued ? 'Message queued. Will be sent when connection is open.' : 'Message sent successfully.',
      data: {
        id: msgId,
        recipient: cleanPhone,
        status: isQueued ? 'queued' : 'sent'
      }
    });
  } catch (err) {
    console.error(`[API v1] Failed to send message via session [${sessionId}]:`, err.message);
    
    // Log failure in background
    await db.logMessage(sessionId, 'FAILED', cleanPhone, message, 'failed');

    return res.status(500).json({
      status: 'error',
      message: err.message || 'Failed to send WhatsApp message.'
    });
  }
});

/**
 * GET /api/v1/status
 * Fetches status report of user-scoped sessions.
 */
router.get('/status', authenticate, (req, res) => {
  const dbStatus = db.getStatus();
  const activeSessions = sessionManager.getAllSessionsStatus()
    .filter(s => s.id.startsWith(`${req.user.id}_`))
    .map(s => ({
      id: s.id.replace(`${req.user.id}_`, ''),
      status: s.status,
      qr: s.qr
    }));

  return res.status(200).json({
    status: 'success',
    data: {
      database: dbStatus,
      sessions: activeSessions
    }
  });
});

/**
 * GET /api/v1/sessions
 * Lists all WhatsApp sessions owned by the authenticated user (or scoped by X-Tenant-Id)
 */
router.get('/sessions', authenticate, resolveTenantContext, (req, res) => {
  const prefix = req.tenant ? `${req.user.id}_t${req.tenant.id}_` : `${req.user.id}_`;
  const userSessions = sessionManager.getAllSessionsStatus()
    .filter(s => s.id.startsWith(prefix))
    .map(s => {
      const mem = sessionManager.sessions.get(s.id);
      const phoneNumber = mem?.phoneNumber || (mem?.socket?.user?.id ? String(mem.socket.user.id).split(':')[0].split('@')[0] : null);
      return {
        sessionId: s.id.slice(prefix.length),
        tenantId: req.tenant ? req.tenant.external_tenant_id : null,
        phoneNumber,
        status: s.status,
        qr: s.qr,
        qrDataUrl: mem?.qrDataUrl || null
      };
    });

  return res.status(200).json({
    status: 'success',
    data: userSessions
  });
});

/**
 * GET /api/v1/sessions/:sessionId
 * Fetches connection status, raw QR string, and base64 PNG qrDataUrl for direct <img src> rendering
 */
router.get('/sessions/:sessionId', authenticate, resolveTenantContext, async (req, res) => {
  const cleanSessionId = String(req.params.sessionId || '').replace(/[^a-zA-Z0-9_\-]/g, '');
  if (!cleanSessionId || cleanSessionId !== req.params.sessionId) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: Invalid sessionId format.'
    });
  }

  const scoped = resolveScopedSession(req, cleanSessionId);
  const session = sessionManager.sessions.get(scoped.sessionKey);

  if (!session) {
    return res.status(404).json({
      status: 'error',
      message: `Session '${cleanSessionId}' not found. Call POST /api/v1/sessions first.`
    });
  }

  let qrDataUrl = session.qrDataUrl || null;
  if (session.qr && !qrDataUrl) {
    try {
      const QRCode = require('qrcode');
      qrDataUrl = await QRCode.toDataURL(session.qr, { margin: 2, width: 320 });
      session.qrDataUrl = qrDataUrl;
    } catch (e) {}
  }

  const phoneNumber = session.phoneNumber || (session.socket?.user?.id ? String(session.socket.user.id).split(':')[0].split('@')[0] : null);

  return res.status(200).json({
    status: 'success',
    data: {
      sessionId: cleanSessionId,
      tenantId: req.tenant ? req.tenant.external_tenant_id : null,
      phoneNumber,
      status: session.status,
      qr: session.qr || null,
      qrDataUrl
    }
  });
});

/**
 * GET /api/v1/sessions/:sessionId/qr.png
 * Returns QR Code directly as image/png binary
 */
router.get('/sessions/:sessionId/qr.png', authenticate, resolveTenantContext, async (req, res) => {
  const cleanSessionId = String(req.params.sessionId || '').replace(/[^a-zA-Z0-9_\-]/g, '');
  if (!cleanSessionId || cleanSessionId !== req.params.sessionId) {
    return res.status(400).json({ status: 'error', message: 'Invalid sessionId format.' });
  }
  const scoped = resolveScopedSession(req, cleanSessionId);
  const session = sessionManager.sessions.get(scoped.sessionKey);
  if (!session || !session.qr) {
    return res.status(404).json({ status: 'error', message: 'QR code not available (session may already be connected or not started).' });
  }
  try {
    const QRCode = require('qrcode');
    const pngBuffer = await QRCode.toBuffer(session.qr, { type: 'png', margin: 2, width: 320 });
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'no-store');
    return res.send(pngBuffer);
  } catch (err) {
    return res.status(500).json({ status: 'error', message: 'Failed to render QR PNG.' });
  }
});

/**
 * DELETE /api/v1/sessions/:sessionId
 * Gracefully logs out and removes a dynamic session via REST API
 */
router.delete('/sessions/:sessionId', authenticate, resolveTenantContext, async (req, res) => {
  const cleanSessionId = String(req.params.sessionId || '').replace(/[^a-zA-Z0-9_\-]/g, '');
  if (!cleanSessionId || cleanSessionId !== req.params.sessionId) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: Invalid sessionId format.'
    });
  }

  const scoped = resolveScopedSession(req, cleanSessionId);
  try {
    const io = req.app.get('socketio');
    await sessionManager.deleteSession(scoped.sessionKey, io);
    return res.status(200).json({
      status: 'success',
      message: `Session '${cleanSessionId}' disconnected and removed.`
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * POST /api/v1/sessions
 * Creates or initializes a new WhatsApp session (user or tenant-scoped).
 */
router.post('/sessions', authenticate, resolveTenantContext, async (req, res) => {
  const { sessionId } = req.body;
  const rawSession = sessionId || 'default';

  if (typeof rawSession !== 'string') {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "sessionId" must be a string.'
    });
  }

  // Sanitize sessionId to prevent directory traversal (max 40 chars)
  const cleanSessionId = rawSession.replace(/[^a-zA-Z0-9_\-]/g, '');
  if (!cleanSessionId || cleanSessionId !== rawSession || cleanSessionId.length > 40) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "sessionId" must be 1-40 alphanumeric characters (hyphens/underscores allowed).'
    });
  }

  const scoped = resolveScopedSession(req, cleanSessionId);
  const prefixedSessionId = scoped.sessionKey;

  try {
    const io = req.app.get('socketio');
    // Non-blocking initialization
    sessionManager.initSession(prefixedSessionId, io).catch(err => {
      console.error(`[API v1] Lazy session init error for ${prefixedSessionId}:`, err.message);
    });

    return res.status(200).json({
      status: 'success',
      message: `Session '${cleanSessionId}' initialization triggered.`
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * Helper to run the campaign in the background sequentially
 */
async function runCampaignWorker(campaign, io) {
  let successCount = 0;
  let failedCount = 0;
  const campaignId = campaign.id;
  const sessionId = campaign.session_id; // already prefixed
  const userId = sessionId.split('_')[0];

  console.log(`[CampaignWorker: ${campaignId}] Starting background sender for ${campaign.total_recipients} contacts.`);
  
  // Mark campaign processing
  await db.updateCampaignStatus(campaignId, 'processing', 0, 0);
  if (io) {
    const list = await db.getCampaigns(userId);
    // Strip user prefix for front-end safety
    const cleanList = list.map(c => ({
      ...c,
      session_id: c.session_id.replace(`${userId}_`, '')
    }));
    io.to(`user_${userId}`).emit('all-campaigns', cleanList);
  }

  for (const rec of campaign.recipients) {
    // Check if campaign was paused or cancelled mid-run
    const currentState = await db.getCampaignDetails(campaignId);
    if (!currentState || currentState.status === 'paused' || currentState.status === 'cancelled') {
      console.log(`[CampaignWorker: ${campaignId}] Stopping worker because campaign status is '${currentState?.status}'.`);
      if (io) {
        const list = await db.getCampaigns(userId);
        const cleanList = list.map(c => ({ ...c, session_id: c.session_id.replace(`${userId}_`, '') }));
        io.to(`user_${userId}`).emit('all-campaigns', cleanList);
      }
      return;
    }

    try {
      await sessionManager.sendMessage(sessionId, rec.phone, campaign.message);
      successCount++;
      await db.updateRecipientStatus(campaignId, rec.phone, 'sent');
    } catch (err) {
      failedCount++;
      await db.updateRecipientStatus(campaignId, rec.phone, 'failed', err.message);
    }

    const totalSent = (campaign.initialSentCount || 0) + successCount;
    const totalFailed = (campaign.initialFailedCount || 0) + failedCount;

    // Update progress counters in DB
    await db.updateCampaignStatus(campaignId, 'processing', totalSent, totalFailed);

    // Stream progress update to the dashboard clients
    if (io) {
      io.to(`user_${userId}`).emit('campaign-progress', {
        campaignId,
        sentCount: totalSent,
        failedCount: totalFailed,
        totalRecipients: campaign.total_recipients,
        status: 'processing'
      });
    }
  }

  const finalSent = (campaign.initialSentCount || 0) + successCount;
  const finalFailed = (campaign.initialFailedCount || 0) + failedCount;

  // Mark campaign completed
  console.log(`[CampaignWorker: ${campaignId}] Finished. Success: ${finalSent} | Failed: ${finalFailed}.`);
  await db.updateCampaignStatus(campaignId, 'completed', finalSent, finalFailed);
  
  if (io) {
    io.to(`user_${userId}`).emit('campaign-progress', {
      campaignId,
      sentCount: finalSent,
      failedCount: finalFailed,
      totalRecipients: campaign.total_recipients,
      status: 'completed'
    });
    const list = await db.getCampaigns(userId);
    const cleanList = list.map(c => ({
      ...c,
      session_id: c.session_id.replace(`${userId}_`, '')
    }));
    io.to(`user_${userId}`).emit('all-campaigns', cleanList);
  }
}

/**
 * POST /api/v1/broadcasts
 * Creates and launches a new broadcast campaign.
 */
router.post('/broadcasts', authenticate, async (req, res) => {
  const { name, sessionId, message, recipients } = req.body;
  const userSessionId = sessionId || 'default';
  const activeSessionId = `${req.user.id}_${userSessionId}`;

  // Basic Validation
  if (!name || typeof name !== 'string') {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "name" parameter is required and must be a string.'
    });
  }

  if (!message || typeof message !== 'string') {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "message" parameter is required and must be a string.'
    });
  }

  if (!recipients || !Array.isArray(recipients) || recipients.length === 0) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "recipients" parameter is required and must be a non-empty array of phone numbers.'
    });
  }

  // Sanitize and format all phone numbers
  const formattedRecipients = [];
  const seenNumbers = new Set();
  
  for (let num of recipients) {
    if (typeof num !== 'string') continue;
    const clean = sessionManager.formatPhoneNumber(num);
    if (clean && clean.length >= 8 && !seenNumbers.has(clean)) {
      formattedRecipients.push(clean);
      seenNumbers.add(clean);
    }
  }

  if (formattedRecipients.length === 0) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: No valid recipient phone numbers provided (must be at least 8 digits).'
    });
  }

  // Check if session exists and is connected
  const session = sessionManager.sessions.get(activeSessionId);
  if (!session) {
    return res.status(400).json({
      status: 'error',
      message: `Bad Request: WhatsApp Account '${userSessionId}' is not registered.`
    });
  }

  if (session.status !== 'connected') {
    return res.status(400).json({
      status: 'error',
      message: `Bad Request: WhatsApp Account '${userSessionId}' is not connected. Current status: ${session.status}`
    });
  }

  try {
    const io = req.app.get('socketio');
    
    // Save to Database
    const campaign = await db.createCampaign(name, activeSessionId, message, formattedRecipients);

    // Run non-blocking background worker
    runCampaignWorker(campaign, io).catch(err => {
      console.error(`[API v1] Campaign worker initialization error:`, err.message);
    });

    return res.status(200).json({
      status: 'success',
      message: 'Broadcast campaign initialized and running in the background.',
      data: {
        campaignId: campaign.id,
        name: campaign.name,
        totalRecipients: campaign.total_recipients
      }
    });
  } catch (err) {
    console.error('[API v1] Failed to create broadcast campaign:', err.message);
    return res.status(500).json({
      status: 'error',
      message: err.message || 'Failed to create broadcast campaign.'
    });
  }
});

/**
 * GET /api/v1/broadcasts
 * Returns all campaign histories.
 */
router.get('/broadcasts', authenticate, async (req, res) => {
  try {
    const campaigns = await db.getCampaigns(req.user.id);
    const cleanCampaigns = campaigns.map(c => ({
      ...c,
      session_id: c.session_id.replace(`${req.user.id}_`, '')
    }));

    return res.status(200).json({
      status: 'success',
      data: cleanCampaigns
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * GET /api/v1/broadcasts/:id
 * Returns details of a specific campaign including recipient logs.
 */
router.get('/broadcasts/:id', authenticate, async (req, res) => {
  const campaignId = req.params.id;
  try {
    const details = await db.getCampaignDetails(campaignId);
    if (!details || !details.session_id.startsWith(`${req.user.id}_`)) {
      return res.status(404).json({
        status: 'error',
        message: `Campaign with ID ${campaignId} not found.`
      });
    }
    
    const cleanDetails = {
      ...details,
      session_id: details.session_id.replace(`${req.user.id}_`, '')
    };

    return res.status(200).json({
      status: 'success',
      data: cleanDetails
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * POST /api/v1/broadcasts/:id/pause | resume | cancel
 */
router.post('/broadcasts/:id/:action(pause|resume|cancel)', authenticate, async (req, res) => {
  const { id, action } = req.params;
  try {
    const details = await db.getCampaignDetails(id);
    if (!details || !details.session_id.startsWith(`${req.user.id}_`)) {
      return res.status(404).json({ status: 'error', message: 'Campaign not found.' });
    }

    if (action === 'pause') {
      await db.updateCampaignControl(id, req.user.id, 'paused');
      return res.json({ status: 'success', message: 'Campaign paused.' });
    }
    if (action === 'cancel') {
      await db.updateCampaignControl(id, req.user.id, 'cancelled');
      return res.json({ status: 'success', message: 'Campaign cancelled.' });
    }
    if (action === 'resume') {
      const pending = await db.getPendingCampaignRecipients(id);
      if (pending.length === 0) {
        await db.updateCampaignStatus(id, 'completed', details.sent_count, details.failed_count);
        return res.json({ status: 'success', message: 'All recipients already processed.' });
      }
      const io = req.app.get('socketio');
      const resumedCampaign = {
        ...details,
        recipients: pending,
        initialSentCount: details.sent_count || 0,
        initialFailedCount: details.failed_count || 0
      };
      runCampaignWorker(resumedCampaign, io).catch(err => {
        console.error(`[API v1] Campaign resume error:`, err.message);
      });
      return res.json({ status: 'success', message: `Campaign resumed for ${pending.length} remaining recipients.` });
    }
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

/**
 * GET /api/v1/chats
 * Returns active chat threads list for a session (user or tenant-scoped).
 */
router.get('/chats', authenticate, resolveTenantContext, async (req, res) => {
  const scoped = resolveScopedSession(req, req.query.session || 'default');
  if (!scoped) {
    return res.status(400).json({ status: 'error', message: 'Invalid session name.' });
  }
  const sessionId = scoped.sessionKey;
  try {
    const chats = await db.getChats(sessionId);
    return res.status(200).json({
      status: 'success',
      data: chats
    });
  } catch (err) {
    console.error(`[API v1] Failed to fetch chats for session [${scoped.cleanSlug}]:`, err.message);
    return res.status(500).json({
      status: 'error',
      message: err.message || 'Failed to fetch conversations.'
    });
  }
});

/**
 * GET /api/v1/chats/:phone/messages
 * Returns message history for a specific phone number (user or tenant-scoped).
 */
router.get('/chats/:phone/messages', authenticate, resolveTenantContext, async (req, res) => {
  const scoped = resolveScopedSession(req, req.query.session || 'default');
  if (!scoped) {
    return res.status(400).json({ status: 'error', message: 'Invalid session name.' });
  }
  const sessionId = scoped.sessionKey;
  const phone = req.params.phone;

  if (!phone) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "phone" parameter in path is required.'
    });
  }

  try {
    const messages = await db.getChatMessages(sessionId, phone);
    return res.status(200).json({
      status: 'success',
      data: messages
    });
  } catch (err) {
    console.error(`[API v1] Failed to fetch messages for phone [${phone}] under session [${userSessionId}]:`, err.message);
    return res.status(500).json({
      status: 'error',
      message: err.message || 'Failed to fetch message history.'
    });
  }
});

// =========================================================
// AUTHENTICATION ENDPOINTS
// =========================================================

/**
 * POST /api/v1/auth/register
 * Register new user
 */
router.post('/auth/register', authRateLimiter, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "email" and "password" are required.'
    });
  }
  if (typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({
      status: 'error',
      message: 'Password minimal harus terdiri dari 6 karakter.'
    });
  }

  try {
    const passwordHash = bcrypt.hashSync(password, 10);
    const user = await db.createUser(email, passwordHash, 'user');

    // Auto-generate a default API Key for this new user (stored hashed only)
    const defaultKey = 'key_' + crypto.randomBytes(16).toString('hex');
    const keyHash = crypto.createHash('sha256').update(defaultKey).digest('hex');
    const keyPreview = defaultKey.substring(0, 8) + '...' + defaultKey.substring(defaultKey.length - 4);
    await db.createApiKey(user.id, 'Default API Key', keyHash, keyPreview);

    return res.status(200).json({
      status: 'success',
      message: 'Registration successful.'
    });
  } catch (err) {
    return res.status(400).json({
      status: 'error',
      message: err.message || 'Registration failed.'
    });
  }
});

/**
 * POST /api/v1/auth/login
 * User login
 */
router.post('/auth/login', authRateLimiter, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "email" and "password" are required.'
    });
  }

  try {
    const user = await db.getUserByEmail(email);
    if (!user || user.is_active === 0) {
      return res.status(401).json({
        status: 'error',
        message: 'Unauthorized: Invalid email or password.'
      });
    }

    const isMatch = bcrypt.compareSync(password, user.password_hash);
    if (!isMatch) {
      return res.status(401).json({
        status: 'error',
        message: 'Unauthorized: Invalid email or password.'
      });
    }

    const token = jwt.sign(
      { userId: user.id, email: user.email, role: user.role || 'user' },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    return res.status(200).json({
      status: 'success',
      message: 'Login successful.',
      data: {
        token,
        user: {
          id: user.id,
          email: user.email,
          role: user.role || 'user'
        }
      }
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message || 'Login failed.'
    });
  }
});

/**
 * POST /api/v1/auth/forgot-password
 * Request password reset token and send via WhatsApp (uniform response, hashed token, redacted history)
 */
router.post('/auth/forgot-password', authRateLimiter, async (req, res) => {
  const { email } = req.body;
  if (!email) {
    return res.status(400).json({
      status: 'error',
      message: 'Email is required.'
    });
  }

  const uniformMessage = 'Jika email terdaftar dan terhubung ke nomor WhatsApp aktif, instruksi reset password telah dikirim.';

  try {
    const user = await db.getUserByEmail(email);
    if (!user || user.is_active === 0 || !user.phone) {
      return res.status(200).json({
        status: 'success',
        message: uniformMessage
      });
    }

    const token = crypto.randomBytes(32).toString('hex');
    const expires = new Date(Date.now() + 15 * 60 * 1000); // 15 minutes validity

    const success = await db.setResetToken(email, token, expires);
    if (!success) {
      throw new Error('Gagal menyimpan token reset password.');
    }

    // Prefer user's own connected session, else system admin session (1_default) if connected
    let sendSessionId = `${user.id}_default`;
    const allSessions = sessionManager.getAllSessionsStatus();
    const userConnected = allSessions.find(s => s.id.startsWith(`${user.id}_`) && s.status === 'connected');
    const adminConnected = allSessions.find(s => s.id.startsWith('1_') && s.status === 'connected');
    if (userConnected) {
      sendSessionId = userConnected.id;
    } else if (adminConnected) {
      sendSessionId = adminConnected.id;
    }

    // Use trusted PUBLIC_BASE_URL from .env if configured; fallback to sanitized host
    const baseUrl = (process.env.PUBLIC_BASE_URL || `${req.headers['x-forwarded-proto'] || req.protocol}://${req.headers.host}`).replace(/\/+$/, '');
    const resetUrl = `${baseUrl}/reset.html?token=${token}`;

    const textMessage = `*HANDCAP WhatsApp Gateway*\n\nAnda menerima pesan ini karena ada permintaan pengaturan ulang password akun Anda.\n\nSilakan klik tautan berikut untuk mengatur password baru (berlaku 15 menit):\n\n👉 ${resetUrl}\n\nJika Anda tidak meminta ini, abaikan pesan ini.`;

    // Send with high priority & skipChatHistory so sensitive reset token is never stored in chat logs
    sessionManager.sendMessage(sendSessionId, user.phone, textMessage, 'high', { skipChatHistory: true }).catch(err => {
      console.error('[Forgot Password WA Send Error]:', err.message);
    });

    return res.status(200).json({
      status: 'success',
      message: uniformMessage
    });

  } catch (err) {
    console.error('[Forgot Password Error]:', err.message);
    return res.status(500).json({
      status: 'error',
      message: 'Terjadi kesalahan sistem saat memproses permintaan reset password.'
    });
  }
});

/**
 * POST /api/v1/auth/reset-password
 * Reset user password using atomic token consumption
 */
router.post('/auth/reset-password', authRateLimiter, async (req, res) => {
  const { token, newPassword } = req.body;
  if (!token || !newPassword) {
    return res.status(400).json({
      status: 'error',
      message: 'Token dan Password Baru wajib diisi.'
    });
  }

  if (typeof newPassword !== 'string' || newPassword.length < 6) {
    return res.status(400).json({
      status: 'error',
      message: 'Password baru minimal harus terdiri dari 6 karakter.'
    });
  }

  try {
    const passwordHash = bcrypt.hashSync(newPassword, 10);
    const updated = await db.consumeResetTokenAndUpdatePassword(token, passwordHash);
    if (!updated) {
      return res.status(400).json({
        status: 'error',
        message: 'Token reset password tidak valid atau telah kedaluwarsa.'
      });
    }

    return res.status(200).json({
      status: 'success',
      message: 'Password Anda berhasil diperbarui. Silakan login kembali dengan password baru Anda.'
    });

  } catch (err) {
    console.error('[Reset Password Error]:', err.message);
    return res.status(500).json({
      status: 'error',
      message: 'Terjadi kesalahan sistem saat menyetel ulang password.'
    });
  }
});

/**
 * GET /api/v1/auth/me
 * Retrieves active user details
 */
router.get('/auth/me', authenticate, (req, res) => {
  return res.status(200).json({
    status: 'success',
    data: {
      user: req.user
    }
  });
});

// Admin Authorization Middleware (Role-based + block API-key-only callers)
const isAdmin = (req, res, next) => {
  if (req.authType === 'api_key') {
    return res.status(403).json({
      status: 'error',
      message: 'Forbidden: API keys cannot access admin user management.'
    });
  }
  if (req.user && req.user.role === 'admin') {
    return next();
  }
  return res.status(403).json({
    status: 'error',
    message: 'Forbidden: Admin privilege is required to access user management.'
  });
};

/**
 * GET /api/v1/admin/users
 * Returns list of all users (Admin Only)
 */
router.get('/admin/users', authenticate, isAdmin, async (req, res) => {
  try {
    const users = await db.getAllUsers();
    return res.status(200).json({
      status: 'success',
      data: users
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * GET /api/v1/admin/users/:id
 * Get details of a user including their API Keys & total campaigns (Admin Only)
 */
router.get('/admin/users/:id', authenticate, isAdmin, async (req, res) => {
  const userId = req.params.id;
  try {
    const user = await db.getUserById(userId);
    if (!user) {
      return res.status(404).json({
        status: 'error',
        message: 'User not found.'
      });
    }

    const apiKeys = await db.getApiKeys(userId);
    const campaigns = await db.getCampaigns(userId);
    
    return res.status(200).json({
      status: 'success',
      data: {
        user,
        apiKeysCount: apiKeys.length,
        apiKeys: apiKeys,
        campaignsCount: campaigns.length,
        campaigns: campaigns
      }
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * POST /api/v1/admin/users
 * Create a new user (Admin Only)
 */
router.post('/admin/users', authenticate, isAdmin, async (req, res) => {
  const { email, password, role } = req.body;
  if (!email || !password) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: email and password are required.'
    });
  }
  if (typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({
      status: 'error',
      message: 'Password minimal harus terdiri dari 6 karakter.'
    });
  }
  const safeRole = role === 'admin' ? 'admin' : 'user';
  try {
    const passwordHash = bcrypt.hashSync(password, 10);
    const user = await db.createUser(email, passwordHash, safeRole);

    // Auto-generate a default API Key for this new user (hashed only)
    const defaultKey = 'key_' + crypto.randomBytes(16).toString('hex');
    const keyHash = crypto.createHash('sha256').update(defaultKey).digest('hex');
    const keyPreview = defaultKey.substring(0, 8) + '...' + defaultKey.substring(defaultKey.length - 4);
    await db.createApiKey(user.id, 'Default API Key', keyHash, keyPreview);

    return res.status(200).json({
      status: 'success',
      message: 'User created successfully.',
      data: user
    });
  } catch (err) {
    return res.status(400).json({
      status: 'error',
      message: err.message || 'Failed to create user.'
    });
  }
});

/**
 * PUT /api/v1/admin/users/:id
 * Update a user (Admin Only)
 */
router.put('/admin/users/:id', authenticate, isAdmin, async (req, res) => {
  const userId = parseInt(req.params.id, 10);
  const { email, password, role, isActive } = req.body;
  if (!email) {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: email is required.'
    });
  }
  try {
    const passwordHash = password ? bcrypt.hashSync(password, 10) : null;
    const safeRole = userId === 1 ? 'admin' : (role === 'admin' || role === 'user' ? role : null);
    const safeActive = userId === 1 ? 1 : (isActive !== undefined && isActive !== null ? (Number(isActive) ? 1 : 0) : null);
    const user = await db.updateUser(userId, email, passwordHash, safeRole, safeActive);
    return res.status(200).json({
      status: 'success',
      message: 'User updated successfully.',
      data: user
    });
  } catch (err) {
    return res.status(400).json({
      status: 'error',
      message: err.message || 'Failed to update user.'
    });
  }
});

/**
 * DELETE /api/v1/admin/users/:id
 * Delete a user (Admin Only)
 */
router.delete('/admin/users/:id', authenticate, isAdmin, async (req, res) => {
  const userId = req.params.id;
  try {
    await db.deleteUser(userId);
    return res.status(200).json({
      status: 'success',
      message: 'User deleted successfully.'
    });
  } catch (err) {
    return res.status(400).json({
      status: 'error',
      message: err.message || 'Failed to delete user.'
    });
  }
});

// =========================================================
// API KEY MANAGEMENT ENDPOINTS
// =========================================================

/**
 * GET /api/v1/api-keys
 * Get all API keys for active user
 */
router.get('/api-keys', authenticate, async (req, res) => {
  try {
    const keys = await db.getApiKeys(req.user.id, req.authType === 'jwt');
    return res.status(200).json({
      status: 'success',
      data: keys
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * POST /api/v1/api-keys
 * Create a new API key
 */
router.post('/api-keys', authenticate, async (req, res) => {
  const { name } = req.body;
  if (!name || typeof name !== 'string') {
    return res.status(400).json({
      status: 'error',
      message: 'Bad Request: "name" parameter is required and must be a string.'
    });
  }

  try {
    const crypto = require('crypto');
    const randomKey = 'key_' + crypto.randomBytes(16).toString('hex');
    const keyHash = crypto.createHash('sha256').update(randomKey).digest('hex');
    const keyPreview = randomKey.substring(0, 8) + '...' + randomKey.substring(randomKey.length - 4);
    const newKey = await db.createApiKey(req.user.id, name, keyHash, keyPreview, randomKey);
    return res.status(200).json({
      status: 'success',
      message: 'API Key generated successfully.',
      data: {
        id: newKey.id,
        name: newKey.name,
        key_preview: newKey.key_preview,
        key_value: randomKey, // Plain text returned only once on creation
        created_at: newKey.created_at
      }
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * DELETE /api/v1/api-keys/:id
 * Revokes/deletes an API key
 */
router.delete('/api-keys/:id', authenticate, async (req, res) => {
  const keyId = req.params.id;
  try {
    const success = await db.deleteApiKey(req.user.id, keyId);
    if (success) {
      return res.status(200).json({
        status: 'success',
        message: 'API Key revoked successfully.'
      });
    }
    return res.status(404).json({
      status: 'error',
      message: 'API Key not found or does not belong to active user.'
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * GET /api/v1/mcp
 * Fetch registered active MCP clients scoped to current user
 */
router.get('/mcp', authenticate, async (req, res) => {
  try {
    const registries = await db.getMcpRegistries(req.user.id);
    return res.status(200).json({
      status: 'success',
      data: registries
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * POST /api/v1/mcp
 * Register a new MCP client website (tenant-scoped)
 */
router.post('/mcp', authenticate, async (req, res) => {
  const { projectName, mcpUrl, secretKey, systemInstructions, allowedNumbers } = req.body;
  if (!projectName || !mcpUrl || !secretKey) {
    return res.status(400).json({
      status: 'error',
      message: 'projectName, mcpUrl, and secretKey are required.'
    });
  }

  try {
    const newMcp = await db.createMcpRegistry(req.user.id, projectName, mcpUrl, secretKey, systemInstructions || '', allowedNumbers);
    return res.status(201).json({
      status: 'success',
      message: 'MCP server registered successfully.',
      data: newMcp
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * PUT /api/v1/mcp/:id
 * Update an existing MCP client registration (tenant-scoped)
 */
router.put('/mcp/:id', authenticate, async (req, res) => {
  const { id } = req.params;
  const { projectName, mcpUrl, secretKey, systemInstructions, isActive, allowedNumbers } = req.body;

  if (!projectName || !mcpUrl || !secretKey) {
    return res.status(400).json({
      status: 'error',
      message: 'projectName, mcpUrl, and secretKey are required.'
    });
  }

  try {
    const success = await db.updateMcpRegistry(id, req.user.id, projectName, mcpUrl, secretKey, systemInstructions, isActive, allowedNumbers);
    if (success) {
      return res.status(200).json({
        status: 'success',
        message: 'MCP registry updated successfully.'
      });
    }
    return res.status(404).json({
      status: 'error',
      message: 'MCP registry not found.'
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

/**
 * DELETE /api/v1/mcp/:id
 * Soft delete an MCP client registration (tenant-scoped)
 */
router.delete('/mcp/:id', authenticate, async (req, res) => {
  const { id } = req.params;
  try {
    const success = await db.deleteMcpRegistry(id, req.user.id);
    if (success) {
      return res.status(200).json({
        status: 'success',
        message: 'MCP server soft-deleted successfully.'
      });
    }
    return res.status(404).json({
      status: 'error',
      message: 'MCP registry not found.'
    });
  } catch (err) {
    return res.status(500).json({
      status: 'error',
      message: err.message
    });
  }
});

// =========================================================
// API V2: PERSISTENT MESSAGES WITH IDEMPOTENCY & DELIVERY LOGS
// =========================================================

/**
 * POST /api/v2/messages
 * Enqueues a persistent message job with Idempotency-Key & optional X-Tenant-Id support (HTTP 202)
 */
router.post('/messages', authenticate, resolveTenantContext, messageRateLimiter, async (req, res) => {
  const { phone, message, mediaUrl, mediaType, session, priority, otp } = req.body;
  const idempotencyKey = req.headers['idempotency-key'] || req.body.idempotencyKey || null;
  const scoped = resolveScopedSession(req, session || 'default');
  if (!scoped) {
    return res.status(400).json({ status: 'error', message: 'Invalid session name.' });
  }
  const sessionId = scoped.sessionKey;

  if (!phone || typeof phone !== 'string') {
    return res.status(400).json({ status: 'error', message: '"phone" is required and must be a string.' });
  }

  const cleanMediaUrl = (typeof mediaUrl === 'string' && mediaUrl.trim()) ? mediaUrl.trim() : null;
  const cleanMediaType = cleanMediaUrl ? (mediaType === 'document' ? 'document' : 'image') : null;

  if (cleanMediaUrl && !/^https?:\/\/.+/i.test(cleanMediaUrl)) {
    return res.status(400).json({ status: 'error', message: '"mediaUrl" must be a valid http/https URL.' });
  }
  if (mediaType && !['image', 'document'].includes(mediaType)) {
    return res.status(400).json({ status: 'error', message: '"mediaType" must be "image" or "document".' });
  }

  const cleanMessage = typeof message === 'string' ? message : '';
  if (!cleanMessage && !cleanMediaUrl) {
    return res.status(400).json({ status: 'error', message: '"message" or "mediaUrl" is required.' });
  }

  const cleanPhone = sessionManager.formatPhoneNumber(phone);
  if (cleanPhone.length < 8) {
    return res.status(400).json({ status: 'error', message: 'Invalid phone number format.' });
  }

  try {
    const priorityLevel = (priority === 'high' || otp === true) ? 'high' : 'normal';
    const result = await sessionManager.sendMessage(sessionId, cleanPhone, cleanMessage, priorityLevel, {
      idempotencyKey,
      asyncQueue: true,
      tenantId: req.tenant ? req.tenant.id : null,
      mediaUrl: cleanMediaUrl,
      mediaType: cleanMediaType
    });

    if (
      result.deduplicated &&
      result.job &&
      (result.job.message !== cleanMessage || (result.job.media_url || null) !== cleanMediaUrl)
    ) {
      return res.status(409).json({
        status: 'error',
        message: 'Conflict: Idempotency-Key already used with a different message or mediaUrl payload.'
      });
    }

    return res.status(202).json({
      status: 'success',
      message: result.deduplicated ? 'Idempotent replay: existing job returned.' : 'Message accepted into persistent queue.',
      data: {
        jobId: result.jobId || result?.key?.id,
        recipient: cleanPhone,
        status: result.status || 'queued',
        mediaType: cleanMediaType,
        deduplicated: !!result.deduplicated
      }
    });
  } catch (err) {
    return res.status(400).json({ status: 'error', message: err.message });
  }
});

/**
 * GET /api/v2/messages/:id
 * Get persistent message job status
 */
router.get('/messages/:id', authenticate, async (req, res) => {
  try {
    const job = await db.getMessageJobById(req.params.id, req.user.id);
    if (!job) {
      return res.status(404).json({ status: 'error', message: 'Message job not found.' });
    }
    return res.json({
      status: 'success',
      data: {
        ...job,
        session_id: job.session_id.replace(`${req.user.id}_`, '')
      }
    });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

/**
 * GET /api/v1/jobs
 * List recent persistent message jobs for Delivery Logs dashboard
 */
router.get('/jobs', authenticate, async (req, res) => {
  try {
    const { status, limit } = req.query;
    const jobs = await db.getMessageJobs(req.user.id, status || null, limit || 50);
    const cleanJobs = jobs.map(j => ({
      ...j,
      session_id: j.session_id.replace(`${req.user.id}_`, '')
    }));
    return res.json({ status: 'success', data: cleanJobs });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

// =========================================================
// WORKSPACE WEBHOOKS ENDPOINTS
// =========================================================

router.get('/webhooks', authenticate, async (req, res) => {
  try {
    const endpoints = await db.getWebhookEndpoints(req.user.id, req.authType === 'jwt');
    return res.json({ status: 'success', data: endpoints });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

router.post('/webhooks', authenticate, async (req, res) => {
  const { url, secret, events } = req.body;
  if (!url || typeof url !== 'string' || !/^https?:\/\//i.test(url)) {
    return res.status(400).json({ status: 'error', message: 'Valid http/https webhook URL is required.' });
  }
  try {
    const webhookSecret = (secret && secret.trim()) ? secret.trim() : ('whsec_' + crypto.randomBytes(16).toString('hex'));
    const created = await db.createWebhookEndpoint(
      req.user.id,
      url.trim(),
      webhookSecret,
      events || 'session.update,message.status,message.inbound'
    );
    return res.status(201).json({
      status: 'success',
      message: 'Webhook endpoint created.',
      data: { ...created, secret: webhookSecret }
    });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

router.delete('/webhooks/:id', authenticate, async (req, res) => {
  try {
    const deleted = await db.deleteWebhookEndpoint(req.params.id, req.user.id);
    if (!deleted) {
      return res.status(404).json({ status: 'error', message: 'Webhook endpoint not found.' });
    }
    return res.json({ status: 'success', message: 'Webhook endpoint deleted.' });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

router.get('/webhooks/deliveries', authenticate, async (req, res) => {
  try {
    const deliveries = await db.getWebhookDeliveries(req.user.id, 30);
    return res.json({ status: 'success', data: deliveries });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

router.post('/webhooks/test', authenticate, async (req, res) => {
  try {
    await sessionManager.dispatchWebhook(req.user.id, 'webhook.test', {
      message: 'HANDCAP Webhook Ping Test',
      triggeredBy: req.user.email,
      timestamp: new Date().toISOString()
    });
    return res.json({ status: 'success', message: 'Test webhook dispatched. Check delivery logs.' });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

// =========================================================
// SAAS MULTI-TENANT MANAGEMENT ENDPOINTS
// =========================================================

router.get('/tenants', authenticate, async (req, res) => {
  try {
    const tenants = await db.getTenantsByOwner(req.user.id);
    return res.json({ status: 'success', data: tenants });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

router.post('/tenants', authenticate, async (req, res) => {
  const { externalTenantId, name, rateLimitPerMin } = req.body;
  if (!externalTenantId || !/^[a-zA-Z0-9_\-]{1,64}$/.test(String(externalTenantId))) {
    return res.status(400).json({
      status: 'error',
      message: 'externalTenantId is required (1-64 alphanumeric, hyphens, underscores).'
    });
  }
  try {
    const tenant = await db.resolveOrCreateTenant(req.user.id, externalTenantId, name, rateLimitPerMin || 50);
    return res.status(201).json({ status: 'success', data: tenant });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

router.patch('/tenants/:externalTenantId', authenticate, async (req, res) => {
  const { status, name, rateLimitPerMin } = req.body;
  if (status && !['active', 'suspended'].includes(status)) {
    return res.status(400).json({ status: 'error', message: 'status must be active or suspended.' });
  }
  try {
    const updated = await db.updateTenant(req.user.id, req.params.externalTenantId, { status, name, rateLimitPerMin });
    if (!updated) {
      return res.status(404).json({ status: 'error', message: 'Tenant not found.' });
    }
    return res.json({ status: 'success', data: updated });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

module.exports = router;



