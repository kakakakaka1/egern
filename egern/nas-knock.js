/**
 * Egern NAS Dynamic Whitelist Sync Script
 * - MODE=network  : Triggered automatically on network change (Wi-Fi <-> 4G/5G)
 * - MODE=schedule : Periodic fallback for silent carrier CGNAT IP rotation
 * - MODE=status   : Manual run to sync & display current NAS whitelist via notification
 */

// --- Pure JS SHA-256 & HMAC-SHA256 (zero external dependencies) ---
function utf8ToBytes(str) {
  const bytes = [];
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c < 0x80) {
      bytes.push(c);
    } else if (c < 0x800) {
      bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(++i);
      const cp = 0x10000 + (((c & 0x3ff) << 10) | (next & 0x3ff));
      bytes.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      );
    } else {
      bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return bytes;
}

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function sha256Bytes(msgBytes) {
  const bytes = msgBytes.slice();
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while ((bytes.length % 64) !== 56) bytes.push(0);
  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  bytes.push(
    (hi >>> 24) & 0xff, (hi >>> 16) & 0xff, (hi >>> 8) & 0xff, hi & 0xff,
    (lo >>> 24) & 0xff, (lo >>> 16) & 0xff, (lo >>> 8) & 0xff, lo & 0xff
  );

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Array(64);

  for (let i = 0; i < bytes.length; i += 64) {
    for (let j = 0; j < 16; j++) {
      const idx = i + j * 4;
      w[j] = ((bytes[idx] << 24) | (bytes[idx + 1] << 16) | (bytes[idx + 2] << 8) | bytes[idx + 3]) >>> 0;
    }
    for (let j = 16; j < 64; j++) {
      const s0 = ((w[j - 15] >>> 7) | (w[j - 15] << 25)) ^ ((w[j - 15] >>> 18) | (w[j - 15] << 14)) ^ (w[j - 15] >>> 3);
      const s1 = ((w[j - 2] >>> 17) | (w[j - 2] << 15)) ^ ((w[j - 2] >>> 19) | (w[j - 2] << 13)) ^ (w[j - 2] >>> 10);
      w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let j = 0; j < 64; j++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[j] + w[j]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = [];
  for (const v of [h0, h1, h2, h3, h4, h5, h6, h7]) {
    out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
  }
  return out;
}

function hmacSha256Hex(keyStr, msgStr) {
  let key = utf8ToBytes(keyStr);
  if (key.length > 64) key = sha256Bytes(key);
  while (key.length < 64) key.push(0);
  const oPad = new Array(64);
  const iPad = new Array(64);
  for (let i = 0; i < 64; i++) {
    oPad[i] = key[i] ^ 0x5c;
    iPad[i] = key[i] ^ 0x36;
  }
  const inner = sha256Bytes(iPad.concat(utf8ToBytes(msgStr)));
  const digest = sha256Bytes(oPad.concat(inner));
  return digest.map((b) => b.toString(16).padStart(2, '0')).join('');
}

function makeNonce() {
  const rand = Math.floor(Math.random() * 1e12).toString(36);
  return `${Date.now().toString(36)}${rand}`.padEnd(12, '0');
}

function trimSlash(url) {
  return String(url || '').trim().replace(/\/+$/, '');
}

function parseList(raw) {
  return String(raw || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatTtl(sec) {
  if (sec === null || sec === undefined) return '永久';
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h > 0 ? `${h}h${m}m` : `${m}m`;
}

function signedHeaders(method, path, clientId, secret) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = makeNonce();
  const payload = `${method.toUpperCase()}\n${path}\n${clientId}\n${ts}\n${nonce}`;
  const sig = hmacSha256Hex(secret, payload);
  return {
    'X-Client-Id': clientId,
    'X-Timestamp': ts,
    'X-Nonce': nonce,
    'X-Signature': sig,
  };
}

async function callApi(ctx, endpoints, method, path, clientId, secret, bodyObj, timeoutMs) {
  let lastErr = null;
  for (const base of endpoints) {
    if (!base) continue;
    const url = `${base}${path}`;
    const headers = signedHeaders(method, path, clientId, secret);
    const opts = {
      headers,
      timeout: timeoutMs || 6000,
      policy: 'DIRECT',
    };
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(bodyObj || {});
    }
    try {
      const resp = method === 'POST'
        ? await ctx.http.post(url, opts)
        : await ctx.http.get(url, opts);
      if (resp.status >= 200 && resp.status < 300) {
        const data = await resp.json();
        return { ok: true, endpoint: base, data };
      }
      lastErr = `HTTP ${resp.status} (${base})`;
    } catch (e) {
      lastErr = `${base}: ${e && e.message ? e.message : String(e)}`;
    }
  }
  return { ok: false, error: lastErr || 'No reachable endpoint' };
}

async function detectHome(ctx, cfg) {
  const ssid = (ctx.device && ctx.device.wifi && ctx.device.wifi.ssid) ? String(ctx.device.wifi.ssid).trim() : '';
  const localIp = (ctx.device && ctx.device.ipv4 && ctx.device.ipv4.address) ? String(ctx.device.ipv4.address).trim() : '';

  // 1. Explicit SSID match
  if (ssid && cfg.homeSsids.length > 0) {
    if (cfg.homeSsids.includes(ssid)) {
      return { atHome: true, reason: `Wi-Fi(${ssid})`, ssid, localIp };
    }
  }

  // 2. Smart LAN probe when on Wi-Fi (handles empty HOME_SSIDS or renamed home Wi-Fi safely)
  if (ssid && cfg.lanEndpoint) {
    const isLikelyHomeSubnet =
      localIp.startsWith('192.168.2.') ||
      localIp.startsWith('192.168.0.') ||
      cfg.homeSsids.length === 0;
    if (isLikelyHomeSubnet) {
      const probe = await callApi(ctx, [cfg.lanEndpoint], 'GET', '/api/whitelist', cfg.clientId, cfg.secret, null, 1800);
      if (probe.ok) {
        return { atHome: true, reason: `LAN直连(${ssid || localIp})`, ssid, localIp, snapshot: probe.data };
      }
    }
  }

  return {
    atHome: false,
    reason: ssid ? `外部Wi-Fi(${ssid})` : '蜂窝网络',
    ssid,
    localIp,
  };
}

function getConfig(ctx) {
  const env = ctx.env || {};
  return {
    mode: String(env.MODE || 'network').toLowerCase(),
    apiEndpoint: trimSlash(env.API_ENDPOINT || 'http://fn.rar.li:8861'),
    backupEndpoint: trimSlash(env.BACKUP_ENDPOINT || 'http://pve.111143.xyz:8861'),
    lanEndpoint: trimSlash(env.LAN_ENDPOINT || 'http://192.168.2.13:8861'),
    secret: String(env.API_SECRET || '').trim(),
    clientId: String(env.CLIENT_ID || 'iphone').trim() || 'iphone',
    homeSsids: parseList(env.HOME_SSIDS || ''),
    revokeOnHome: String(env.REVOKE_ON_HOME || 'true').toLowerCase() !== 'false',
    notifyOnChange: String(env.NOTIFY_ON_CHANGE || 'true').toLowerCase() !== 'false',
  };
}

const STORAGE_KEY = 'nas_ip_knock_state_v1';

function readCache(ctx) {
  try {
    return ctx.storage.getJSON(STORAGE_KEY) || {};
  } catch (_) {
    return {};
  }
}

function writeCache(ctx, obj) {
  try {
    ctx.storage.setJSON(STORAGE_KEY, obj);
  } catch (_) {}
}

export default async function (ctx) {
  const cfg = getConfig(ctx);
  if (!cfg.secret) {
    if (cfg.mode === 'status') {
      ctx.notify({
        title: 'NAS 白名单未配置',
        body: '请在 Egern 模块 Env 中填写 API_SECRET 后重试。',
      });
    }
    return;
  }

  const cache = readCache(ctx);
  const net = await detectHome(ctx, cfg);
  const wanEndpoints = [cfg.apiEndpoint, cfg.backupEndpoint].filter(Boolean);

  // --- Home LAN branch ---
  if (net.atHome) {
    let revokedMsg = '';
    if (cfg.revokeOnHome && (cache.lastIp || cfg.mode === 'network')) {
      const revEndpoints = [cfg.lanEndpoint, ...wanEndpoints].filter(Boolean);
      const rev = await callApi(ctx, revEndpoints, 'POST', '/api/revoke', cfg.clientId, cfg.secret, {}, 4000);
      if (rev.ok && rev.data && rev.data.status === 'revoked' && rev.data.removed_ips.length > 0) {
        revokedMsg = `已回收外网 IP: ${rev.data.removed_ips.join(', ')}`;
        writeCache(ctx, {
          ...cache,
          atHome: true,
          lastIp: null,
          lastSyncAt: Math.floor(Date.now() / 1000),
        });
        if (cfg.notifyOnChange && cfg.mode !== 'status') {
          ctx.notify({
            title: 'NAS 白名单已回收',
            subtitle: net.reason,
            body: revokedMsg,
            sound: false,
          });
        }
      } else if (rev.ok) {
        writeCache(ctx, { ...cache, atHome: true, lastIp: null, lastSyncAt: Math.floor(Date.now() / 1000) });
      }
    }

    if (cfg.mode === 'status') {
      let snap = net.snapshot;
      if (!snap) {
        const q = await callApi(ctx, [cfg.lanEndpoint, ...wanEndpoints], 'GET', '/api/whitelist', cfg.clientId, cfg.secret, null, 5000);
        if (q.ok) snap = q.data;
      }
      if (snap) {
        const clients = (snap.dynamic && snap.dynamic.clients) || [];
        const dynLines = clients.length
          ? clients.map((c) => `• ${c.client_id}: ${[c.v4, c.v6].filter(Boolean).join('/')} (${formatTtl(c.ttl_remaining)})`)
          : ['• 动态白名单为空'];
        const staticCnt = ((snap.static && snap.static.v4) || []).length;
        ctx.notify({
          title: 'NAS 白名单（家里内网）',
          subtitle: revokedMsg || `识别 IP: ${snap.requester_ip}`,
          body: `${dynLines.join('\n')}\n静态白名单: ${staticCnt} 条 | 放行端口: ${((snap.static && snap.static.tcp_ports) || []).join(',')}`,
        });
      } else {
        ctx.notify({ title: 'NAS 白名单查询失败', body: '内网与公网接口均不可达' });
      }
    }
    return;
  }

  // --- Outside Home (Cellular / External Wi-Fi) branch ---
  const knockRes = await callApi(
    ctx,
    wanEndpoints,
    'POST',
    '/api/knock',
    cfg.clientId,
    cfg.secret,
    { note: net.reason },
    7000
  );

  if (!knockRes.ok) {
    if (cfg.mode === 'status') {
      ctx.notify({
        title: 'NAS 白名单同步失败',
        subtitle: net.reason,
        body: knockRes.error,
      });
    }
    return;
  }

  const d = knockRes.data || {};
  const nowSec = Math.floor(Date.now() / 1000);
  if (d.status === 'added' || d.status === 'updated' || d.status === 'unchanged') {
    writeCache(ctx, {
      atHome: false,
      lastIp: d.ip,
      lastStatus: d.status,
      lastSyncAt: nowSec,
      endpoint: knockRes.endpoint,
    });
  }

  if (cfg.mode !== 'status') {
    if (cfg.notifyOnChange && (d.status === 'added' || d.status === 'updated')) {
      const body = d.status === 'updated'
        ? `新 IP: ${d.ip}\n已清理旧 IP: ${d.previous_ip || '-'}`
        : `已放行全端口访问: ${d.ip}`;
      ctx.notify({
        title: d.status === 'updated' ? 'NAS 白名单已更新' : 'NAS 白名单已放行',
        subtitle: `${net.reason} · ${cfg.clientId}`,
        body,
        sound: false,
      });
    }
    return;
  }

  // Manual status mode: also fetch full whitelist snapshot
  const wl = await callApi(ctx, [knockRes.endpoint, ...wanEndpoints], 'GET', '/api/whitelist', cfg.clientId, cfg.secret, null, 5000);
  if (wl.ok && wl.data) {
    const snap = wl.data;
    const clients = (snap.dynamic && snap.dynamic.clients) || [];
    const dynLines = clients.length
      ? clients.map((c) => `• ${c.client_id}: ${[c.v4, c.v6].filter(Boolean).join('/')} (${formatTtl(c.ttl_remaining)})`)
      : ['• 动态白名单为空'];
    const staticV4 = (snap.static && snap.static.v4) || [];
    ctx.notify({
      title: 'NAS 白名单状态',
      subtitle: `本机 CN IP: ${d.ip || snap.requester_ip} (${d.status || 'ok'})`,
      body: `${dynLines.join('\n')}\n静态白名单(${staticV4.length}): ${staticV4.slice(0, 4).join(', ')}${staticV4.length > 4 ? ' ...' : ''}`,
    });
  } else {
    ctx.notify({
      title: 'NAS 白名单已同步',
      subtitle: net.reason,
      body: `当前放行 IP: ${d.ip || '-'} (${d.status || 'ok'})`,
    });
  }
}
