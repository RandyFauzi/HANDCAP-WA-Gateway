const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });

let pool = null;
let isConnected = false;

const ENCRYPTION_SECRET = crypto
  .createHash('sha256')
  .update(process.env.JWT_SECRET || 'supersecretjwtkey')
  .digest();

function encryptSecret(plainText) {
  if (!plainText) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_SECRET, iv);
  const encrypted = Buffer.concat([cipher.update(String(plainText), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptSecret(stored) {
  if (!stored || !String(stored).startsWith('enc:')) return null;
  try {
    const parts = String(stored).split(':');
    if (parts.length !== 4) return null;
    const iv = Buffer.from(parts[1], 'hex');
    const tag = Buffer.from(parts[2], 'hex');
    const data = Buffer.from(parts[3], 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', ENCRYPTION_SECRET, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch (e) {
    return null;
  }
}


// =========================================================
// INITIALIZATION
// =========================================================

async function connectDb() {
  const hasDbConfig = process.env.DB_HOST && process.env.DB_USER && process.env.DB_NAME;
  if (!hasDbConfig) throw new Error("Database configuration (DB_HOST, DB_USER, DB_NAME) is missing in .env.");

  pool = mysql.createPool({
    host: process.env.DB_HOST,
    port: parseInt(process.env.DB_PORT || '3306'),
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
    charset: 'utf8mb4'
  });

  try {
    const conn = await pool.getConnection();
    await conn.ping();
    conn.release();
    isConnected = true;
    console.log('Database (MySQL) connected successfully.');

    // Auto-create tables
      await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
          id INT AUTO_INCREMENT PRIMARY KEY,
          email VARCHAR(100) UNIQUE NOT NULL,
          password_hash VARCHAR(255) NOT NULL,
          phone VARCHAR(20) NULL,
          reset_token VARCHAR(255) NULL,
          reset_expires TIMESTAMP NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      // Migration: Add new columns to users table if they do not exist
      try {
        const [phoneCol] = await pool.query("SHOW COLUMNS FROM users LIKE 'phone'");
        if (phoneCol.length === 0) {
          await pool.query("ALTER TABLE users ADD COLUMN phone VARCHAR(20) NULL AFTER password_hash");
          console.log("Migration: Added phone column to users table.");
        }
        const [tokenCol] = await pool.query("SHOW COLUMNS FROM users LIKE 'reset_token'");
        if (tokenCol.length === 0) {
          await pool.query("ALTER TABLE users ADD COLUMN reset_token VARCHAR(255) NULL AFTER phone");
          await pool.query("ALTER TABLE users ADD COLUMN reset_expires TIMESTAMP NULL AFTER reset_token");
          console.log("Migration: Added reset_token and reset_expires columns to users table.");
        }
        const [roleCol] = await pool.query("SHOW COLUMNS FROM users LIKE 'role'");
        if (roleCol.length === 0) {
          await pool.query("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'user' AFTER phone");
          await pool.query("UPDATE users SET role = 'admin' WHERE id = 1 OR email = 'randyfauzi24@gmail.com'");
          console.log("Migration: Added role column to users table.");
        }
        const [activeCol] = await pool.query("SHOW COLUMNS FROM users LIKE 'is_active'");
        if (activeCol.length === 0) {
          await pool.query("ALTER TABLE users ADD COLUMN is_active TINYINT(1) NOT NULL DEFAULT 1 AFTER role");
          console.log("Migration: Added is_active column to users table.");
        }
      } catch (err) {
        console.warn("Migration warning: failed to add users helper columns:", err.message);
      }

      await pool.query(`
        CREATE TABLE IF NOT EXISTS api_keys (
          id INT AUTO_INCREMENT PRIMARY KEY,
          user_id INT NOT NULL,
          key_hash VARCHAR(100) UNIQUE,
          key_preview VARCHAR(100),
          key_value VARCHAR(100),
          name VARCHAR(100) NOT NULL,
          scopes VARCHAR(255) NOT NULL DEFAULT 'messages:send,sessions:read,chats:read',
          last_used_at TIMESTAMP NULL DEFAULT NULL,
          revoked_at TIMESTAMP NULL DEFAULT NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      // Migration: Add key_value, scopes, last_used_at, revoked_at columns if missing
      try {
        const [cols] = await pool.query("SHOW COLUMNS FROM api_keys LIKE 'key_value'");
        if (cols.length === 0) {
          await pool.query("ALTER TABLE api_keys ADD COLUMN key_value VARCHAR(100) NULL AFTER key_preview");
          console.log("Migration: Added key_value column to api_keys table.");
        }
        const [scopeCols] = await pool.query("SHOW COLUMNS FROM api_keys LIKE 'scopes'");
        if (scopeCols.length === 0) {
          await pool.query("ALTER TABLE api_keys ADD COLUMN scopes VARCHAR(255) NOT NULL DEFAULT 'messages:send,sessions:read,chats:read' AFTER name");
        }
        const [lastUsedCols] = await pool.query("SHOW COLUMNS FROM api_keys LIKE 'last_used_at'");
        if (lastUsedCols.length === 0) {
          await pool.query("ALTER TABLE api_keys ADD COLUMN last_used_at TIMESTAMP NULL DEFAULT NULL AFTER scopes");
        }
        const [revokedCols] = await pool.query("SHOW COLUMNS FROM api_keys LIKE 'revoked_at'");
        if (revokedCols.length === 0) {
          await pool.query("ALTER TABLE api_keys ADD COLUMN revoked_at TIMESTAMP NULL DEFAULT NULL AFTER last_used_at");
        }
      } catch (err) {
        console.warn("Migration warning: failed to check/add api_keys columns:", err.message);
      }

      await pool.query(`
        CREATE TABLE IF NOT EXISTS sent_messages (
          id INT AUTO_INCREMENT PRIMARY KEY,
          session_id VARCHAR(50) NOT NULL,
          msg_id VARCHAR(100),
          recipient VARCHAR(50) NOT NULL,
          message TEXT NOT NULL,
          status VARCHAR(20) DEFAULT 'sent',
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS campaigns (
          id INT AUTO_INCREMENT PRIMARY KEY,
          name VARCHAR(100) NOT NULL,
          session_id VARCHAR(50) NOT NULL,
          message TEXT NOT NULL,
          total_recipients INT NOT NULL,
          sent_count INT DEFAULT 0,
          failed_count INT DEFAULT 0,
          status VARCHAR(20) DEFAULT 'pending',
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS campaign_recipients (
          id INT AUTO_INCREMENT PRIMARY KEY,
          campaign_id INT NOT NULL,
          phone VARCHAR(20) NOT NULL,
          status VARCHAR(20) DEFAULT 'pending',
          error_message TEXT,
          sent_at TIMESTAMP NULL DEFAULT NULL,
          FOREIGN KEY (campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS chat_messages (
          id INT AUTO_INCREMENT PRIMARY KEY,
          session_id VARCHAR(50) NOT NULL,
          msg_id VARCHAR(100) NOT NULL,
          phone VARCHAR(50) NOT NULL,
          message TEXT NOT NULL,
          from_me TINYINT(1) NOT NULL DEFAULT 0,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          UNIQUE KEY uq_msg_id (msg_id),
          INDEX idx_session_phone (session_id, phone),
          INDEX idx_created_at (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS mcp_registry (
          id INT AUTO_INCREMENT PRIMARY KEY,
          user_id INT NULL,
          project_name VARCHAR(100) NOT NULL,
          mcp_url VARCHAR(255) NOT NULL,
          secret_key VARCHAR(255) NOT NULL,
          system_instructions TEXT,
          allowed_numbers TEXT NULL,
          is_active TINYINT(1) NOT NULL DEFAULT 1,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          deleted_at TIMESTAMP NULL DEFAULT NULL,
          INDEX idx_mcp_user (user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      // Migration: Add allowed_numbers & user_id columns to mcp_registry
      try {
        const [mcpCols] = await pool.query("SHOW COLUMNS FROM mcp_registry LIKE 'allowed_numbers'");
        if (mcpCols.length === 0) {
          await pool.query("ALTER TABLE mcp_registry ADD COLUMN allowed_numbers TEXT NULL AFTER system_instructions");
          console.log("Migration: Added allowed_numbers column to mcp_registry table.");
        }
        const [mcpUserCols] = await pool.query("SHOW COLUMNS FROM mcp_registry LIKE 'user_id'");
        if (mcpUserCols.length === 0) {
          await pool.query("ALTER TABLE mcp_registry ADD COLUMN user_id INT NULL AFTER id");
          await pool.query("UPDATE mcp_registry SET user_id = 1 WHERE user_id IS NULL");
          console.log("Migration: Added user_id column to mcp_registry table.");
        }
      } catch (err) {
        console.warn("Migration warning: failed to check/add mcp_registry columns:", err.message);
      }

      // Persistent Message Jobs (Queue & Idempotency)
      await pool.query(`
        CREATE TABLE IF NOT EXISTS message_jobs (
          id VARCHAR(64) PRIMARY KEY,
          user_id INT NOT NULL,
          tenant_id INT NULL,
          session_id VARCHAR(50) NOT NULL,
          recipient VARCHAR(50) NOT NULL,
          message TEXT NOT NULL,
          media_url VARCHAR(500) NULL,
          media_type VARCHAR(20) NULL,
          priority VARCHAR(10) NOT NULL DEFAULT 'normal',
          status VARCHAR(20) NOT NULL DEFAULT 'queued',
          idempotency_key VARCHAR(128) NULL,
          provider_msg_id VARCHAR(128) NULL,
          attempt_count INT NOT NULL DEFAULT 0,
          max_attempts INT NOT NULL DEFAULT 3,
          error_message TEXT NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          UNIQUE KEY uq_user_idempotency (user_id, idempotency_key),
          INDEX idx_session_status (session_id, status),
          INDEX idx_user_created (user_id, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      // Additive media columns migration for existing message_jobs
      try {
        const [mCols] = await pool.query("SHOW COLUMNS FROM message_jobs LIKE 'media_url'");
        if (mCols.length === 0) {
          await pool.query("ALTER TABLE message_jobs ADD COLUMN media_url VARCHAR(500) NULL AFTER message, ADD COLUMN media_type VARCHAR(20) NULL AFTER media_url");
        }
      } catch (err) {
        console.warn('Migration warning (message_jobs.media_url):', err.message);
      }

      // Per-workspace Webhook Endpoints & Delivery Logs
      await pool.query(`
        CREATE TABLE IF NOT EXISTS webhook_endpoints (
          id INT AUTO_INCREMENT PRIMARY KEY,
          user_id INT NOT NULL,
          url VARCHAR(500) NOT NULL,
          secret VARCHAR(128) NOT NULL,
          events VARCHAR(255) NOT NULL DEFAULT 'session.update,message.status,message.inbound',
          is_active TINYINT(1) NOT NULL DEFAULT 1,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          INDEX idx_webhook_user (user_id),
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS webhook_deliveries (
          id INT AUTO_INCREMENT PRIMARY KEY,
          endpoint_id INT NOT NULL,
          user_id INT NOT NULL,
          event_type VARCHAR(64) NOT NULL,
          payload JSON NULL,
          status VARCHAR(20) NOT NULL DEFAULT 'pending',
          response_code INT NULL,
          error_message TEXT NULL,
          attempt_count INT NOT NULL DEFAULT 1,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_wd_user (user_id, created_at),
          FOREIGN KEY (endpoint_id) REFERENCES webhook_endpoints(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      // Multi-Tenant SaaS: Tenants / Workspaces & WA Sessions Registry
      await pool.query(`
        CREATE TABLE IF NOT EXISTS tenants (
          id INT AUTO_INCREMENT PRIMARY KEY,
          owner_user_id INT NOT NULL,
          external_tenant_id VARCHAR(100) NOT NULL,
          name VARCHAR(150) NULL,
          status VARCHAR(20) NOT NULL DEFAULT 'active',
          rate_limit_per_min INT NOT NULL DEFAULT 50,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          UNIQUE KEY uq_owner_external_tenant (owner_user_id, external_tenant_id),
          INDEX idx_tenants_owner (owner_user_id),
          FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS wa_sessions (
          id INT AUTO_INCREMENT PRIMARY KEY,
          owner_user_id INT NOT NULL,
          tenant_id INT NULL,
          session_key VARCHAR(100) NOT NULL,
          session_slug VARCHAR(64) NOT NULL,
          phone_number VARCHAR(30) NULL,
          status VARCHAR(20) NOT NULL DEFAULT 'disconnected',
          last_connected_at TIMESTAMP NULL DEFAULT NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          UNIQUE KEY uq_session_key (session_key),
          INDEX idx_ws_owner_tenant (owner_user_id, tenant_id),
          FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE SET NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
      `);

      // Additive tenant_id column migrations on core operational tables
      for (const tbl of ['message_jobs', 'campaigns', 'chat_messages', 'webhook_endpoints']) {
        try {
          const [tCols] = await pool.query(`SHOW COLUMNS FROM ${tbl} LIKE 'tenant_id'`);
          if (tCols.length === 0) {
            await pool.query(`ALTER TABLE ${tbl} ADD COLUMN tenant_id INT NULL, ADD INDEX idx_${tbl}_tenant (tenant_id)`);
          }
        } catch (err) {
          console.warn(`Migration warning (${tbl}.tenant_id):`, err.message);
        }
      }

      console.log('Database tables initialized (users, api_keys, sent_messages, campaigns, campaign_recipients, chat_messages, mcp_registry, message_jobs, webhook_endpoints, webhook_deliveries, tenants, wa_sessions).');

      // Seed main admin user if not exists (only when DB is empty; use env if provided)
      const email = process.env.ADMIN_EMAIL || 'randyfauzi24@gmail.com';
      const defaultPhone = process.env.ADMIN_PHONE || '08123456789';
      const [rows] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);
      if (rows.length === 0) {
        const initialPassword = process.env.ADMIN_PASSWORD || 'password';
        const passwordHash = bcrypt.hashSync(initialPassword, 10);
        await pool.query('INSERT INTO users (email, password_hash, phone, role) VALUES (?, ?, ?, ?)', [email, passwordHash, defaultPhone, 'admin']);
        const [newUser] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);
        const userId = newUser[0].id;
        console.log(`[Database Seed] Main admin ${email} seeded successfully.`);

        const defaultApiKey = process.env.API_KEY || ('key_' + crypto.randomBytes(16).toString('hex'));
        const defaultHash = crypto.createHash('sha256').update(defaultApiKey).digest('hex');
        const defaultPreview = defaultApiKey.substring(0, 8) + '...' + defaultApiKey.substring(Math.max(0, defaultApiKey.length - 4));
        await pool.query(
          'INSERT INTO api_keys (user_id, key_hash, key_preview, key_value, name, scopes) VALUES (?, ?, ?, NULL, ?, ?)',
          [userId, defaultHash, defaultPreview, 'Default API Key', 'messages:send,sessions:read,chats:read']
        );
        console.log(`[Database Seed] Default API Key seeded for ${email}.`);
      } else {
        await pool.query('UPDATE users SET phone = COALESCE(phone, ?), role = ? WHERE email = ?', [defaultPhone, 'admin', email]);
      }

      // Security cleanup: redact any legacy unencrypted key_value stored in DB (preserve AES-256-GCM enc: values)
      try {
        await pool.query("UPDATE api_keys SET key_value = NULL WHERE key_value IS NOT NULL AND key_value NOT LIKE 'enc:%'");
      } catch (e) {}

    return true;
  } catch (err) {
    pool = null;
    isConnected = false;
    throw new Error('Database connection failed. Reason: ' + err.message);
  }
}

// =========================================================
// LOGGING
// =========================================================

/**
 * Log message sending status (Single API Send)
 */
async function logMessage(sessionId, msgId, recipient, message, status = 'sent') {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    await pool.query(
      'INSERT INTO sent_messages (session_id, msg_id, recipient, message, status) VALUES (?, ?, ?, ?, ?)',
      [sessionId, msgId, recipient, message, status]
    );
    return { sessionId, msgId, recipient, message, status };
  } catch (err) {
    console.error('Failed to log message to database:', err.message);
    return null;
  }
}

/**
 * Update message log status and ID (e.g. from queued to sent)
 */
async function updateMessageStatus(fakeMsgId, realMsgId, status) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    await pool.query(
      'UPDATE sent_messages SET msg_id = ?, status = ? WHERE msg_id = ?',
      [realMsgId, status, fakeMsgId]
    );
    return true;
  } catch (err) {
    console.error('Failed to update message status in database:', err.message);
    return null;
  }
}

// =========================================================
// CAMPAIGNS
// =========================================================

/**
 * Create a new Broadcast Campaign
 */
async function createCampaign(name, sessionId, message, recipients) {
  if (!pool || !isConnected) throw new Error("Database not connected.");

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    await conn.query(
      'INSERT INTO campaigns (name, session_id, message, total_recipients) VALUES (?, ?, ?, ?)',
      [name, sessionId, message, recipients.length]
    );
    const [idRes] = await conn.query('SELECT LAST_INSERT_ID() as id');
    const campaignId = idRes[0].id;

    const [campaignRows] = await conn.query('SELECT * FROM campaigns WHERE id = ?', [campaignId]);
    const campaign = campaignRows[0];

    const mappedRecipients = [];
    for (const phone of recipients) {
      await conn.query('INSERT INTO campaign_recipients (campaign_id, phone) VALUES (?, ?)', [campaignId, phone]);
      const [recIdRes] = await conn.query('SELECT LAST_INSERT_ID() as id');
      mappedRecipients.push({ id: recIdRes[0].id, campaign_id: campaignId, phone, status: 'pending', error_message: null, sent_at: null });
    }

    await conn.commit();
    return { ...campaign, recipients: mappedRecipients };
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

/**
 * Update Campaign Status and counters
 */
async function updateCampaignStatus(campaignId, status, sentCount, failedCount) {
  const id = parseInt(campaignId);

  if (!pool || !isConnected) throw new Error("Database not connected.");

  try {
    await pool.query(
      'UPDATE campaigns SET status = COALESCE(?, status), sent_count = COALESCE(?, sent_count), failed_count = COALESCE(?, failed_count) WHERE id = ?',
      [status, sentCount, failedCount, id]
    );
    const [rows] = await pool.query('SELECT * FROM campaigns WHERE id = ?', [id]);
    return rows[0];
  } catch (err) {
    console.error(`Failed to update campaign ${id} status:`, err.message);
    return null;
  }
}

/**
 * Update Recipient Status in a Campaign
 */
async function updateRecipientStatus(campaignId, phone, status, errorMessage = null) {
  const cid = parseInt(campaignId);

  if (!pool || !isConnected) throw new Error("Database not connected.");

  try {
    await pool.query(
      `UPDATE campaign_recipients
       SET status = ?, error_message = ?,
           sent_at = CASE WHEN ? = 'sent' THEN CURRENT_TIMESTAMP ELSE NULL END
       WHERE campaign_id = ? AND phone = ?`,
      [status, errorMessage, status, cid, phone]
    );
    const [rows] = await pool.query(
      'SELECT * FROM campaign_recipients WHERE campaign_id = ? AND phone = ?',
      [cid, phone]
    );
    return rows[0];
  } catch (err) {
    console.error(`Failed to update recipient ${phone} status:`, err.message);
    return null;
  }
}

/**
 * Get all Campaigns (Sorted newest first)
 */
async function getCampaigns(userId) {
  if (!pool || !isConnected) throw new Error("Database not connected.");

  try {
    const prefix = `${userId}_`;
    const [rows] = await pool.query(
      'SELECT * FROM campaigns WHERE LEFT(session_id, CHAR_LENGTH(?)) = ? ORDER BY created_at DESC',
      [prefix, prefix]
    );
    return rows;
  } catch (err) {
    console.error('Failed to query campaigns:', err.message);
    return [];
  }
}

/**
 * Update campaign control status (pause, resume, cancel)
 */
async function updateCampaignControl(campaignId, userId, newStatus) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const prefix = `${userId}_`;
  const [res] = await pool.query(
    'UPDATE campaigns SET status = ? WHERE id = ? AND LEFT(session_id, CHAR_LENGTH(?)) = ?',
    [newStatus, parseInt(campaignId), prefix, prefix]
  );
  return res.affectedRows > 0;
}

/**
 * Get pending recipients for resuming a campaign
 */
async function getPendingCampaignRecipients(campaignId) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const [rows] = await pool.query(
    "SELECT * FROM campaign_recipients WHERE campaign_id = ? AND status = 'pending' ORDER BY id ASC",
    [parseInt(campaignId)]
  );
  return rows;
}

/**
 * Get details of a single Campaign including all recipients
 */
async function getCampaignDetails(campaignId) {
  const id = parseInt(campaignId);

  if (!pool || !isConnected) throw new Error("Database not connected.");

  try {
    const [campaignRows] = await pool.query('SELECT * FROM campaigns WHERE id = ?', [id]);
    if (campaignRows.length === 0) return null;
    const campaign = campaignRows[0];

    const [recRows] = await pool.query(
      'SELECT * FROM campaign_recipients WHERE campaign_id = ? ORDER BY id ASC',
      [id]
    );
    return { ...campaign, recipients: recRows };
  } catch (err) {
    console.error(`Failed to fetch details for campaign ${id}:`, err.message);
    return null;
  }
}

/**
 * Returns database connection status
 */
function getStatus() {
  return {
    enabled: !!pool,
    connected: isConnected
  };
}

// =========================================================
// CHAT MESSAGES
// =========================================================

/**
 * Save chat message (incoming or outgoing)
 */
async function saveChatMessage(sessionId, msgId, phone, message, fromMe = false) {
  if (!pool || !isConnected) throw new Error("Database not connected.");

  try {
    // MySQL: INSERT IGNORE to silently skip duplicate msg_id
    await pool.query(
      'INSERT IGNORE INTO chat_messages (session_id, msg_id, phone, message, from_me) VALUES (?, ?, ?, ?, ?)',
      [sessionId, msgId, phone, message, fromMe ? 1 : 0]
    );
    const [rows] = await pool.query('SELECT * FROM chat_messages WHERE msg_id = ?', [msgId]);
    return rows[0] || null;
  } catch (err) {
    console.error('Failed to save chat message to database:', err.message);
    return null;
  }
}

/**
 * Get active conversations list (chats)
 * Returns one row per phone with the latest message — MySQL compatible
 */
async function getChats(sessionId) {
  if (!pool || !isConnected) throw new Error("Database not connected.");

  try {
    // MySQL-compatible latest-per-group query with MAX(id) tie-breaker
    const [rows] = await pool.query(`
      SELECT c.phone, c.message, c.from_me, c.created_at
      FROM chat_messages c
      INNER JOIN (
        SELECT MAX(id) AS max_id
        FROM chat_messages
        WHERE session_id = ?
        GROUP BY phone
      ) latest ON c.id = latest.max_id
      ORDER BY c.id DESC
    `, [sessionId]);
    return rows;
  } catch (err) {
    console.error('Failed to query active chats:', err.message);
    return [];
  }
}

/**
 * Get message history for a specific conversation
 */
async function getChatMessages(sessionId, phone, limit = 100) {
  if (!pool || !isConnected) throw new Error("Database not connected.");

  try {
    const safeLimit = Math.min(Math.max(parseInt(limit) || 100, 1), 500);
    const [rows] = await pool.query(
      'SELECT * FROM (SELECT * FROM chat_messages WHERE session_id = ? AND phone = ? ORDER BY id DESC LIMIT ?) sub ORDER BY id ASC',
      [sessionId, phone, safeLimit]
    );
    return rows;
  } catch (err) {
    console.error(`Failed to query messages for phone ${phone}:`, err.message);
    return [];
  }
}

// =========================================================
// USER MANAGEMENT
// =========================================================

async function createUser(email, passwordHash, role = 'user') {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    await pool.query(
      'INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)',
      [email, passwordHash, role]
    );
    const [rows] = await pool.query('SELECT id, email, role, is_active, created_at FROM users WHERE email = ?', [email]);
    return rows[0];
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      throw new Error('Email already registered.');
    }
    throw err;
  }
}

async function getUserByEmail(email) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
    return rows[0] || null;
  } catch (err) {
    console.error('Failed to get user by email:', err.message);
    return null;
  }
}

async function getUserById(id) {
  const uid = parseInt(id);
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [rows] = await pool.query('SELECT id, email, phone, role, is_active, created_at FROM users WHERE id = ?', [uid]);
    return rows[0] || null;
  } catch (err) {
    console.error('Failed to get user by id:', err.message);
    return null;
  }
}

async function getAllUsers() {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [rows] = await pool.query('SELECT id, email, phone, role, is_active, created_at FROM users ORDER BY id ASC');
    return rows;
  } catch (err) {
    console.error('Failed to get all users:', err.message);
    return [];
  }
}

async function updateUser(userId, email, passwordHash = null, role = null, isActive = null) {
  const uid = parseInt(userId);
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const updates = ['email = ?'];
    const params = [email];
    if (passwordHash) {
      updates.push('password_hash = ?');
      params.push(passwordHash);
    }
    if (role !== null) {
      updates.push('role = ?');
      params.push(role);
    }
    if (isActive !== null) {
      updates.push('is_active = ?');
      params.push(isActive ? 1 : 0);
    }
    params.push(uid);
    await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
    const [rows] = await pool.query('SELECT id, email, phone, role, is_active, created_at FROM users WHERE id = ?', [uid]);
    if (rows.length === 0) throw new Error('User not found.');
    return rows[0];
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') throw new Error('Email already registered.');
    throw err;
  }
}

async function deleteUser(userId) {
  const uid = parseInt(userId);
  if (uid === 1) {
    throw new Error('Cannot delete the primary admin user.');
  }
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [res] = await pool.query('DELETE FROM users WHERE id = ?', [uid]);
    return res.affectedRows > 0;
  } catch (err) {
    console.error('Failed to delete user:', err.message);
    throw err;
  }
}

// =========================================================
// API KEY MANAGEMENT
// =========================================================

async function getApiKeys(userId, includeDecrypted = false) {
  const uid = parseInt(userId);
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [rows] = await pool.query(
      'SELECT id, name, key_preview, key_value, scopes, last_used_at, created_at FROM api_keys WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC',
      [uid]
    );
    return rows.map(r => ({
      id: r.id,
      name: r.name,
      key_preview: r.key_preview,
      key_value: includeDecrypted ? decryptSecret(r.key_value) : null,
      scopes: r.scopes,
      last_used_at: r.last_used_at,
      created_at: r.created_at
    }));
  } catch (err) {
    console.error('Failed to get API keys:', err.message);
    return [];
  }
}

async function createApiKey(userId, name, keyHash, keyPreview, keyValue = null, scopes = 'messages:send,sessions:read,chats:read') {
  const uid = parseInt(userId);
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const encryptedVal = keyValue ? encryptSecret(keyValue) : null;
    await pool.query(
      'INSERT INTO api_keys (user_id, name, key_hash, key_preview, key_value, scopes) VALUES (?, ?, ?, ?, ?, ?)',
      [uid, name, keyHash, keyPreview, encryptedVal, scopes]
    );
    const [rows] = await pool.query('SELECT id, name, key_preview, scopes, created_at FROM api_keys WHERE key_hash = ?', [keyHash]);
    return rows[0];
  } catch (err) {
    console.error('Failed to create API key:', err.message);
    throw err;
  }
}

async function deleteApiKey(userId, keyId) {
  const uid = parseInt(userId);
  const kid = parseInt(keyId);
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [res] = await pool.query('UPDATE api_keys SET revoked_at = NOW() WHERE id = ? AND user_id = ? AND revoked_at IS NULL', [kid, uid]);
    return res.affectedRows > 0;
  } catch (err) {
    console.error('Failed to revoke API key:', err.message);
    return false;
  }
}

async function verifyApiKey(rawKey) {
  const keyHash = crypto.createHash('sha256').update(rawKey).digest('hex');
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [rows] = await pool.query(
      'SELECT ak.id as key_id, ak.scopes, u.id, u.email, u.role, u.is_active FROM api_keys ak JOIN users u ON ak.user_id = u.id WHERE ak.key_hash = ? AND ak.revoked_at IS NULL AND u.is_active = 1',
      [keyHash]
    );
    if (rows[0]) {
      pool.query('UPDATE api_keys SET last_used_at = NOW() WHERE id = ?', [rows[0].key_id]).catch(() => {});
    }
    return rows[0] || null;
  } catch (err) {
    console.error('Failed to verify API key:', err.message);
    return null;
  }
}

async function setResetToken(email, rawToken, expires) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const [res] = await pool.query(
      'UPDATE users SET reset_token = ?, reset_expires = ? WHERE email = ? AND is_active = 1',
      [tokenHash, expires, email]
    );
    return res.affectedRows > 0;
  } catch (err) {
    console.error('Failed to set reset token:', err.message);
    return false;
  }
}

async function getUserByResetToken(rawToken) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const [rows] = await pool.query(
      'SELECT * FROM users WHERE reset_token = ? AND reset_expires > NOW() AND is_active = 1',
      [tokenHash]
    );
    return rows[0] || null;
  } catch (err) {
    console.error('Failed to get user by reset token:', err.message);
    return null;
  }
}

async function consumeResetTokenAndUpdatePassword(rawToken, passwordHash) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const [res] = await pool.query(
      'UPDATE users SET password_hash = ?, reset_token = NULL, reset_expires = NULL WHERE reset_token = ? AND reset_expires > NOW() AND is_active = 1',
      [passwordHash, tokenHash]
    );
    return res.affectedRows > 0;
  } catch (err) {
    console.error('Failed to consume reset token:', err.message);
    return false;
  }
}

async function resetUserPassword(userId, passwordHash) {
  const uid = parseInt(userId);
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [res] = await pool.query(
      'UPDATE users SET password_hash = ?, reset_token = NULL, reset_expires = NULL WHERE id = ?',
      [passwordHash, uid]
    );
    return res.affectedRows > 0;
  } catch (err) {
    console.error('Failed to reset user password:', err.message);
    return false;
  }
}

// =========================================================
// MCP REGISTRY MANAGEMENT (Central AI Hub - Tenant Scoped)
// =========================================================

async function getMcpRegistries(userId = null) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    if (userId !== null) {
      const [rows] = await pool.query(
        'SELECT id, user_id, project_name, mcp_url, secret_key, system_instructions, allowed_numbers, is_active, created_at, updated_at FROM mcp_registry WHERE deleted_at IS NULL AND user_id = ? ORDER BY created_at DESC',
        [parseInt(userId)]
      );
      return rows;
    }
    const [rows] = await pool.query(
      'SELECT id, user_id, project_name, mcp_url, secret_key, system_instructions, allowed_numbers, is_active, created_at, updated_at FROM mcp_registry WHERE deleted_at IS NULL ORDER BY created_at DESC'
    );
    return rows;
  } catch (err) {
    console.error('Failed to get MCP registries:', err.message);
    return [];
  }
}

async function createMcpRegistry(userId, projectName, mcpUrl, secretKey, systemInstructions = '', allowedNumbers = null) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const uid = parseInt(userId);
    const [insertRes] = await pool.query(
      'INSERT INTO mcp_registry (user_id, project_name, mcp_url, secret_key, system_instructions, allowed_numbers) VALUES (?, ?, ?, ?, ?, ?)',
      [uid, projectName, mcpUrl, secretKey, systemInstructions, allowedNumbers]
    );
    const [rows] = await pool.query(
      'SELECT * FROM mcp_registry WHERE id = ?',
      [insertRes.insertId]
    );
    return rows[0];
  } catch (err) {
    console.error('Failed to create MCP registry:', err.message);
    throw err;
  }
}

async function updateMcpRegistry(id, userId, projectName, mcpUrl, secretKey, systemInstructions, isActive, allowedNumbers = null) {
  const rid = parseInt(id);
  const uid = parseInt(userId);
  const activeStatus = isActive ? 1 : 0;
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [res] = await pool.query(
      'UPDATE mcp_registry SET project_name = ?, mcp_url = ?, secret_key = ?, system_instructions = ?, allowed_numbers = ?, is_active = ? WHERE id = ? AND user_id = ? AND deleted_at IS NULL',
      [projectName, mcpUrl, secretKey, systemInstructions, allowedNumbers, activeStatus, rid, uid]
    );
    return res.affectedRows > 0;
  } catch (err) {
    console.error('Failed to update MCP registry:', err.message);
    return false;
  }
}

async function deleteMcpRegistry(id, userId) {
  const rid = parseInt(id);
  const uid = parseInt(userId);
  if (!pool || !isConnected) throw new Error("Database not connected.");
  try {
    const [res] = await pool.query(
      'UPDATE mcp_registry SET deleted_at = NOW() WHERE id = ? AND user_id = ?',
      [rid, uid]
    );
    return res.affectedRows > 0;
  } catch (err) {
    console.error('Failed to soft delete MCP registry:', err.message);
    return false;
  }
}

// =========================================================
// PERSISTENT MESSAGE JOBS (Queue & Idempotency)
// =========================================================

async function createMessageJob({ id, userId, tenantId = null, sessionId, recipient, message, mediaUrl = null, mediaType = null, priority = 'normal', idempotencyKey = null }) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  if (idempotencyKey) {
    const [existing] = await pool.query(
      'SELECT * FROM message_jobs WHERE user_id = ? AND idempotency_key = ?',
      [parseInt(userId), idempotencyKey]
    );
    if (existing.length > 0) {
      return { job: existing[0], deduplicated: true };
    }
  }
  await pool.query(
    'INSERT INTO message_jobs (id, user_id, tenant_id, session_id, recipient, message, media_url, media_type, priority, status, idempotency_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    [id, parseInt(userId), tenantId ? parseInt(tenantId) : null, sessionId, recipient, message, mediaUrl, mediaType, priority, 'queued', idempotencyKey]
  );
  const [rows] = await pool.query('SELECT * FROM message_jobs WHERE id = ?', [id]);
  return { job: rows[0], deduplicated: false };
}

async function updateMessageJobStatus(jobId, status, providerMsgId = null, errorMessage = null, incrementAttempt = false) {
  if (!pool || !isConnected) return false;
  try {
    const attemptSql = incrementAttempt ? ', attempt_count = attempt_count + 1' : '';
    await pool.query(
      `UPDATE message_jobs SET status = ?, provider_msg_id = COALESCE(?, provider_msg_id), error_message = ?${attemptSql} WHERE id = ?`,
      [status, providerMsgId, errorMessage, jobId]
    );
    return true;
  } catch (err) {
    console.error(`Failed to update message job ${jobId}:`, err.message);
    return false;
  }
}

async function getPendingMessageJobs(sessionId) {
  if (!pool || !isConnected) return [];
  try {
    const [rows] = await pool.query(
      "SELECT * FROM message_jobs WHERE session_id = ? AND status IN ('queued', 'processing') ORDER BY FIELD(priority, 'high', 'normal'), created_at ASC",
      [sessionId]
    );
    return rows;
  } catch (err) {
    console.error(`Failed to get pending jobs for ${sessionId}:`, err.message);
    return [];
  }
}

async function getMessageJobById(jobId, userId) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const [rows] = await pool.query(
    'SELECT * FROM message_jobs WHERE id = ? AND user_id = ?',
    [jobId, parseInt(userId)]
  );
  return rows[0] || null;
}

async function getMessageJobs(userId, status = null, limit = 50) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const safeLimit = Math.min(Math.max(parseInt(limit) || 50, 1), 200);
  if (status) {
    const [rows] = await pool.query(
      'SELECT * FROM message_jobs WHERE user_id = ? AND status = ? ORDER BY created_at DESC LIMIT ?',
      [parseInt(userId), status, safeLimit]
    );
    return rows;
  }
  const [rows] = await pool.query(
    'SELECT * FROM message_jobs WHERE user_id = ? ORDER BY created_at DESC LIMIT ?',
    [parseInt(userId), safeLimit]
  );
  return rows;
}

// =========================================================
// WEBHOOK ENDPOINTS & DELIVERIES
// =========================================================

async function getWebhookEndpoints(userId, includeSecret = false) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const cols = includeSecret
    ? 'id, user_id, url, secret, events, is_active, created_at, updated_at'
    : 'id, user_id, url, events, is_active, created_at, updated_at';
  const [rows] = await pool.query(
    `SELECT ${cols} FROM webhook_endpoints WHERE user_id = ? ORDER BY created_at DESC`,
    [parseInt(userId)]
  );
  return rows;
}

async function getActiveWebhookEndpointsForEvent(userId, eventType) {
  if (!pool || !isConnected) return [];
  try {
    const [rows] = await pool.query(
      'SELECT * FROM webhook_endpoints WHERE user_id = ? AND is_active = 1',
      [parseInt(userId)]
    );
    return rows.filter(r => !r.events || r.events.split(',').map(e => e.trim()).includes(eventType));
  } catch (err) {
    return [];
  }
}

async function createWebhookEndpoint(userId, url, secret, events = 'session.update,message.status,message.inbound') {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const [res] = await pool.query(
    'INSERT INTO webhook_endpoints (user_id, url, secret, events) VALUES (?, ?, ?, ?)',
    [parseInt(userId), url, secret, events]
  );
  const [rows] = await pool.query('SELECT id, user_id, url, events, is_active, created_at FROM webhook_endpoints WHERE id = ?', [res.insertId]);
  return rows[0];
}

async function deleteWebhookEndpoint(id, userId) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const [res] = await pool.query('DELETE FROM webhook_endpoints WHERE id = ? AND user_id = ?', [parseInt(id), parseInt(userId)]);
  return res.affectedRows > 0;
}

async function logWebhookDelivery(endpointId, userId, eventType, payload, status, responseCode = null, errorMessage = null) {
  if (!pool || !isConnected) return;
  try {
    await pool.query(
      'INSERT INTO webhook_deliveries (endpoint_id, user_id, event_type, payload, status, response_code, error_message) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [parseInt(endpointId), parseInt(userId), eventType, JSON.stringify(payload), status, responseCode, errorMessage]
    );
  } catch (err) {
    console.error('Failed to log webhook delivery:', err.message);
  }
}

async function getWebhookDeliveries(userId, limit = 30) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const safeLimit = Math.min(Math.max(parseInt(limit) || 30, 1), 100);
  const [rows] = await pool.query(
    'SELECT wd.*, we.url FROM webhook_deliveries wd JOIN webhook_endpoints we ON wd.endpoint_id = we.id WHERE wd.user_id = ? ORDER BY wd.created_at DESC LIMIT ?',
    [parseInt(userId), safeLimit]
  );
  return rows;
}

// =========================================================
// MULTI-TENANT SAAS (Tenants & WA Sessions)
// =========================================================

async function resolveOrCreateTenant(ownerUserId, externalTenantId, name = null, rateLimitPerMin = 120) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const uid = parseInt(ownerUserId);
  const extId = String(externalTenantId).trim();

  const [existing] = await pool.query(
    'SELECT * FROM tenants WHERE owner_user_id = ? AND external_tenant_id = ?',
    [uid, extId]
  );
  if (existing.length > 0) {
    return existing[0];
  }

  await pool.query(
    'INSERT INTO tenants (owner_user_id, external_tenant_id, name, rate_limit_per_min) VALUES (?, ?, ?, ?)',
    [uid, extId, name || extId, parseInt(rateLimitPerMin) || 120]
  );
  const [rows] = await pool.query(
    'SELECT * FROM tenants WHERE owner_user_id = ? AND external_tenant_id = ?',
    [uid, extId]
  );
  return rows[0];
}

async function getTenantsByOwner(ownerUserId) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const [rows] = await pool.query(`
    SELECT t.*,
      (SELECT COUNT(*) FROM wa_sessions ws WHERE ws.tenant_id = t.id) AS total_sessions,
      (SELECT COUNT(*) FROM wa_sessions ws WHERE ws.tenant_id = t.id AND ws.status = 'connected') AS connected_sessions
    FROM tenants t
    WHERE t.owner_user_id = ?
    ORDER BY t.created_at DESC
  `, [parseInt(ownerUserId)]);
  return rows;
}

async function getTenantByInternalId(tenantId) {
  if (!pool || !isConnected || !tenantId) return null;
  try {
    const [rows] = await pool.query('SELECT * FROM tenants WHERE id = ?', [parseInt(tenantId)]);
    return rows[0] || null;
  } catch (err) {
    return null;
  }
}

async function updateTenant(ownerUserId, externalTenantId, { status = null, name = null, rateLimitPerMin = null }) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  const updates = [];
  const params = [];
  if (status) { updates.push('status = ?'); params.push(status); }
  if (name) { updates.push('name = ?'); params.push(name); }
  if (rateLimitPerMin !== null && rateLimitPerMin !== undefined) {
    updates.push('rate_limit_per_min = ?');
    params.push(Math.max(1, parseInt(rateLimitPerMin) || 50));
  }
  if (updates.length === 0) return null;

  params.push(parseInt(ownerUserId), String(externalTenantId));
  await pool.query(
    `UPDATE tenants SET ${updates.join(', ')} WHERE owner_user_id = ? AND external_tenant_id = ?`,
    params
  );
  const [rows] = await pool.query(
    'SELECT * FROM tenants WHERE owner_user_id = ? AND external_tenant_id = ?',
    [parseInt(ownerUserId), String(externalTenantId)]
  );
  return rows[0] || null;
}

async function upsertWaSession({ ownerUserId, tenantId = null, sessionKey, sessionSlug, status = 'connecting', phoneNumber = null }) {
  if (!pool || !isConnected) return null;
  try {
    const connectedAtSql = status === 'connected' ? 'NOW()' : 'last_connected_at';
    await pool.query(`
      INSERT INTO wa_sessions (owner_user_id, tenant_id, session_key, session_slug, phone_number, status, last_connected_at)
      VALUES (?, ?, ?, ?, ?, ?, ${status === 'connected' ? 'NOW()' : 'NULL'})
      ON DUPLICATE KEY UPDATE
        status = VALUES(status),
        phone_number = COALESCE(VALUES(phone_number), phone_number),
        tenant_id = COALESCE(VALUES(tenant_id), tenant_id),
        last_connected_at = ${connectedAtSql}
    `, [parseInt(ownerUserId), tenantId ? parseInt(tenantId) : null, sessionKey, sessionSlug, phoneNumber, status]);
    return true;
  } catch (err) {
    console.warn('upsertWaSession warning:', err.message);
    return false;
  }
}

async function getWaSessions(ownerUserId, tenantId = null) {
  if (!pool || !isConnected) throw new Error("Database not connected.");
  if (tenantId !== null) {
    const [rows] = await pool.query(
      'SELECT * FROM wa_sessions WHERE owner_user_id = ? AND tenant_id = ? ORDER BY created_at DESC',
      [parseInt(ownerUserId), parseInt(tenantId)]
    );
    return rows;
  }
  const [rows] = await pool.query(
    'SELECT * FROM wa_sessions WHERE owner_user_id = ? ORDER BY created_at DESC',
    [parseInt(ownerUserId)]
  );
  return rows;
}

async function deleteWaSessionRecord(sessionKey) {
  if (!pool || !isConnected) return;
  try {
    await pool.query('DELETE FROM wa_sessions WHERE session_key = ?', [sessionKey]);
  } catch (err) {}
}

async function closeDb() {
  if (pool) {
    try {
      await pool.end();
      isConnected = false;
      pool = null;
    } catch (err) {
      console.error('Error closing MySQL pool:', err.message);
    }
  }
}

module.exports = {
  connectDb,
  closeDb,
  logMessage,
  updateMessageStatus,
  createCampaign,
  updateCampaignStatus,
  updateCampaignControl,
  getPendingCampaignRecipients,
  updateRecipientStatus,
  getCampaigns,
  getCampaignDetails,
  getStatus,
  saveChatMessage,
  getChats,
  getChatMessages,
  createUser,
  getUserByEmail,
  getUserById,
  getAllUsers,
  updateUser,
  deleteUser,
  getApiKeys,
  createApiKey,
  deleteApiKey,
  verifyApiKey,
  setResetToken,
  getUserByResetToken,
  consumeResetTokenAndUpdatePassword,
  resetUserPassword,
  getMcpRegistries,
  createMcpRegistry,
  updateMcpRegistry,
  deleteMcpRegistry,
  createMessageJob,
  updateMessageJobStatus,
  getPendingMessageJobs,
  getMessageJobById,
  getMessageJobs,
  getWebhookEndpoints,
  getActiveWebhookEndpointsForEvent,
  createWebhookEndpoint,
  deleteWebhookEndpoint,
  logWebhookDelivery,
  getWebhookDeliveries,
  resolveOrCreateTenant,
  getTenantsByOwner,
  getTenantByInternalId,
  updateTenant,
  upsertWaSession,
  getWaSessions,
  deleteWaSessionRecord,
  pool
};
