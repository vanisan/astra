import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';
import { getBlowfishKeyByPreset, getServerRsaKeyPair } from './server/c4Crypto.ts';
import { attachGatewayServer } from './server/gateway.ts';
import { store } from './server/store.ts';

const PORT = Number(process.env.PORT || 3000);
const R2_MANIFEST_URL = 'https://pub-8c2193b529ae49f386b9b389d8e5c672.r2.dev/folder/manifest.json';
const WEB_CLIENT_ORIGIN = 'https://l2-web.libertastra.workers.dev';

function extractBearer(req: express.Request): string | undefined {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return undefined;
  return auth.slice(7).trim();
}

function requireAdmin(req: express.Request, res: express.Response, next: express.NextFunction): void {
  const token = extractBearer(req);
  if (!store.verifyAdminToken(token)) {
    res.status(401).json({ error: 'Потрібна авторизація адміністратора.' });
    return;
  }
  next();
}

function getBaseUrls(req: express.Request) {
  const configured = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  const proto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() || req.protocol || 'http';
  const host = (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim() || req.get('host') || `localhost:${PORT}`;
  const httpBase = configured && configured.startsWith('http') ? configured : `${proto}://${host}`;
  const wsBase = httpBase.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:');
  return { httpBase, wsBase };
}

function validateUpstreamTarget(target: string): { ok: boolean; error?: string } {
  const clean = target.trim();
  if (!clean) return { ok: false, error: 'Адресу upstream-сервера не задано.' };
  const lastColon = clean.lastIndexOf(':');
  if (lastColon === -1) return { ok: false, error: 'Формат має бути host:port (наприклад l2.example.com:2106).' };
  const host = clean.slice(0, lastColon).replace(/^\[|\]$/g, '').trim();
  const port = Number(clean.slice(lastColon + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: 'Некоректний хост або порт upstream-сервера.' };
  }
  if (!/^[a-zA-Z0-9._:-]+$/.test(host)) {
    return { ok: false, error: 'Неприпустимі символи в імені хоста.' };
  }
  return { ok: true };
}

async function start() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '128kb' }));

  const publicDiscoveryCors: express.RequestHandler = (req, res, next) => {
    const origin = req.headers.origin;
    if (origin) {
      const cfg = store.getConfig();
      const allowed = cfg.allowedOrigins.includes(origin) || origin === WEB_CLIENT_ORIGIN;
      if (allowed) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      }
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  };

  // --- Public Gateway Discovery & Info ---
  app.use('/api/gateway/info', publicDiscoveryCors);
  app.get('/api/gateway/info', (req, res) => {
    const rsa = getServerRsaKeyPair();
    const cfg = store.getConfig();
    const { httpBase, wsBase } = getBaseUrls(req);
    res.json({
      ok: true,
      name: cfg.serverName,
      protocol: cfg.protocolVersion,
      mode: cfg.mode,
      initFormat: cfg.initFormat,
      autoCreateAccounts: cfg.autoCreateAccounts,
      webClientOrigin: WEB_CLIENT_ORIGIN,
      manifestUrl: R2_MANIFEST_URL,
      endpoints: {
        http: httpBase,
        gateway: `${wsBase}/gw`,
        login: `${wsBase}/ws/login`,
        game: `${wsBase}/ws/game`,
        loginAlias: `${wsBase}/login`,
        gameAlias: `${wsBase}/game`,
        console: `${wsBase}/ws/console`,
      },
      crypto: {
        rsaBits: 1024,
        rsaFingerprint: rsa.fingerprint,
        blowfishKeyPreset: cfg.blowfishKeyPreset,
        blowfishEndian: cfg.blowfishEndian,
        blowfishKeyHex: getBlowfishKeyByPreset(cfg.blowfishKeyPreset).toString('hex').toUpperCase(),
      },
      stats: store.getStatsSnapshot(),
    });
  });

  app.get('/api/stats', (_req, res) => {
    res.json({
      stats: store.getStatsSnapshot(),
      config: {
        mode: store.getConfig().mode,
        serverName: store.getConfig().serverName,
        protocolVersion: store.getConfig().protocolVersion,
        autoCreateAccounts: store.getConfig().autoCreateAccounts,
        rateXp: store.getConfig().rateXp,
        rateSp: store.getConfig().rateSp,
        rateAdena: store.getConfig().rateAdena,
        maxPlayers: store.getConfig().maxPlayers,
        initFormat: store.getConfig().initFormat,
      },
      chat: store.chatLog.slice(-40),
    });
  });

  app.get('/api/manifest/check', async (_req, res) => {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      const r = await fetch(R2_MANIFEST_URL, {
        method: 'GET',
        signal: controller.signal,
        headers: { Accept: 'application/json' },
      });
      clearTimeout(timeout);
      if (!r.ok) {
        res.status(502).json({ ok: false, status: r.status, error: `R2 повернув HTTP ${r.status}` });
        return;
      }
      const data = (await r.json()) as { files?: Array<{ path: string; size: number; sha256: string }> };
      const files = Array.isArray(data.files) ? data.files : [];
      const totalBytes = files.reduce((sum, f) => sum + (Number(f.size) || 0), 0);
      res.json({
        ok: true,
        url: R2_MANIFEST_URL,
        fileCount: files.length,
        totalBytes,
        samplePaths: files.slice(0, 6).map((f) => f.path),
        checkedAt: new Date().toISOString(),
      });
    } catch (err) {
      res.status(502).json({
        ok: false,
        url: R2_MANIFEST_URL,
        error: err instanceof Error ? err.message : 'Не вдалося звернутися до R2 маніфесту',
      });
    }
  });

  // --- Admin Auth ---
  app.get('/api/admin/status', (req, res) => {
    const token = extractBearer(req);
    res.json({
      configured: store.isAdminConfigured(),
      envManaged: store.isEnvAdminPasscode(),
      authenticated: store.verifyAdminToken(token),
    });
  });

  app.post('/api/admin/claim', (req, res) => {
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const result = store.claimAdminPassword(password);
    if (!result.ok) {
      res.status(409).json({ error: result.error });
      return;
    }
    const token = store.issueAdminToken();
    res.json({ ok: true, token });
  });

  app.post('/api/admin/login', (req, res) => {
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!store.verifyAdminPassword(password)) {
      res.status(401).json({ error: 'Невірний пароль адміністратора.' });
      return;
    }
    const token = store.issueAdminToken();
    res.json({ ok: true, token });
  });

  app.post('/api/admin/logout', (req, res) => {
    store.revokeAdminToken(extractBearer(req));
    res.json({ ok: true });
  });

  // --- Protected Admin Endpoints ---
  app.get('/api/admin/config', requireAdmin, (_req, res) => {
    res.json(store.getConfig());
  });

  app.put('/api/admin/config', requireAdmin, (req, res) => {
    const b = req.body || {};
    const patch: Record<string, unknown> = {};

    if (b.mode === 'embedded' || b.mode === 'proxy') patch.mode = b.mode;
    if (typeof b.autoCreateAccounts === 'boolean') patch.autoCreateAccounts = b.autoCreateAccounts;
    if (typeof b.serverName === 'string' && b.serverName.trim().length >= 2 && b.serverName.trim().length <= 32) {
      patch.serverName = b.serverName.trim();
    }
    if (typeof b.protocolVersion === 'number' && Number.isInteger(b.protocolVersion) && b.protocolVersion > 0 && b.protocolVersion < 2000) {
      patch.protocolVersion = b.protocolVersion;
    }
    if (typeof b.serverId === 'number' && Number.isInteger(b.serverId) && b.serverId >= 1 && b.serverId <= 127) {
      patch.serverId = b.serverId;
    }
    if (typeof b.maxPlayers === 'number' && Number.isInteger(b.maxPlayers) && b.maxPlayers >= 10 && b.maxPlayers <= 10000) {
      patch.maxPlayers = b.maxPlayers;
    }
    if (typeof b.rateXp === 'number' && b.rateXp >= 1 && b.rateXp <= 1000) patch.rateXp = Math.floor(b.rateXp);
    if (typeof b.rateSp === 'number' && b.rateSp >= 1 && b.rateSp <= 1000) patch.rateSp = Math.floor(b.rateSp);
    if (typeof b.rateAdena === 'number' && b.rateAdena >= 1 && b.rateAdena <= 1000) patch.rateAdena = Math.floor(b.rateAdena);
    if (b.initFormat === 'c4_killer' || b.initFormat === 'c4_785a' || b.initFormat === 'c4_c621') patch.initFormat = b.initFormat;
    if (b.blowfishKeyPreset === 'il_16' || b.blowfishKeyPreset === 'c4_20' || b.blowfishKeyPreset === 'c4_21' || b.blowfishKeyPreset === 'c1_21') {
      patch.blowfishKeyPreset = b.blowfishKeyPreset;
    }
    if (b.blowfishEndian === 'le' || b.blowfishEndian === 'be') patch.blowfishEndian = b.blowfishEndian;
    if (typeof b.publicGameIp === 'string' && /^\d{1,3}(\.\d{1,3}){3}$/.test(b.publicGameIp.trim())) {
      patch.publicGameIp = b.publicGameIp.trim();
    }
    if (typeof b.publicGamePort === 'number' && Number.isInteger(b.publicGamePort) && b.publicGamePort >= 1 && b.publicGamePort <= 65535) {
      patch.publicGamePort = b.publicGamePort;
    }

    if (typeof b.loginTarget === 'string') {
      const t = b.loginTarget.trim();
      if (t) {
        const parsed = validateUpstreamTarget(t);
        if (!parsed.ok) {
          res.status(400).json({ error: `Login Target: ${parsed.error}` });
          return;
        }
      }
      patch.loginTarget = t;
    }

    if (typeof b.gameTarget === 'string') {
      const t = b.gameTarget.trim();
      if (t) {
        const parsed = validateUpstreamTarget(t);
        if (!parsed.ok) {
          res.status(400).json({ error: `Game Target: ${parsed.error}` });
          return;
        }
      }
      patch.gameTarget = t;
    }

    if (Array.isArray(b.allowedOrigins)) {
      const cleanOrigins: string[] = [];
      for (const item of b.allowedOrigins) {
        if (typeof item !== 'string') continue;
        const trimmed = item.trim();
        if (!trimmed) continue;
        try {
          const u = new URL(trimmed);
          if (u.protocol === 'https:' || u.protocol === 'http:') {
            cleanOrigins.push(u.origin);
          }
        } catch {
          res.status(400).json({ error: `Некоректний Origin URL: ${trimmed}` });
          return;
        }
      }
      patch.allowedOrigins = Array.from(new Set(cleanOrigins));
    }

    const updated = store.updateConfig(patch);
    res.json(updated);
  });

  app.get('/api/admin/accounts', requireAdmin, (_req, res) => {
    res.json({
      accounts: store.listAccounts(),
      characters: store.listAllCharacters(),
    });
  });

  app.post('/api/admin/accounts/:username/ban', requireAdmin, (req, res) => {
    const banned = Boolean(req.body?.banned);
    const updated = store.setAccountBanned(req.params.username, banned);
    if (!updated) {
      res.status(404).json({ error: 'Акаунт не знайдено.' });
      return;
    }
    res.json(updated);
  });

  app.delete('/api/admin/accounts/:username', requireAdmin, (req, res) => {
    const ok = store.deleteAccount(req.params.username);
    if (!ok) {
      res.status(404).json({ error: 'Акаунт не знайдено.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/admin/accounts/:username/kick', requireAdmin, (_req, res) => {
    res.json({ ok: true, kicked: 0, note: 'Kick via gateway map not exported; reconnect required.' });
  });

  app.post('/api/admin/packets/clear', requireAdmin, (_req, res) => {
    store.clearPacketTrace();
    res.json({ ok: true });
  });

  app.post('/api/admin/announce', requireAdmin, (req, res) => {
    const text = typeof req.body?.text === 'string' ? req.body.text.trim() : '';
    if (!text) {
      res.status(400).json({ error: 'Повідомлення порожнє.' });
      return;
    }
    store.addChatMessage('Server', 'SYSTEM', text);
    res.json({ ok: true });
  });

  // --- Shared HTTP + WebSocket Server ---
  const server = http.createServer(app);
  attachGatewayServer(server);

  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.resolve('dist/index.html'));
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.resolve('dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve('dist/index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    const rsa = getServerRsaKeyPair();
    console.log(`[L2 C4 Gateway] HTTP + WSS listening on port ${PORT} (protocol 656, RSA=${rsa.fingerprint})`);
  });
}

start().catch((err) => {
  console.error('[L2 C4 Gateway] Failed to start:', err);
  process.exit(1);
});
