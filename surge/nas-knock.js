/**
 * Surge (iOS & Mac) NAS Dynamic Whitelist Sync & Panel Script
 * Modes (via $argument):
 *   mode=network  : Triggered automatically on `network-changed` event
 *   mode=schedule : Triggered periodically via cron (fallback for CGNAT rotation)
 *   mode=panel    : Renders Surge Panel (syncs & displays dynamic/static whitelist)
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
  const oPad = new Array(64), iPad = new Array(64);
  for (let i = 0; i < 64; i++) {
    oPad[i] = key[i] ^ 0x5c;
    iPad[i] = key[i] ^ 0x36;
  }
  const digest = sha256Bytes(oPad.concat(sha256Bytes(iPad.concat(utf8ToBytes(msgStr)))));
  return digest.map((b) => b.toString(16).padStart(2, '0')).join('');
}

function makeNonce() {
  return `${Date.now().toString(36)}${Math.floor(Math.random() * 1e12).toString(36)}`.padEnd(12, '0');
}

function stripQuotes(s) {
  return String(s || '').trim().replace(/^["']|["']$/g, '').trim();
}

function trimSlash(url) {
  return stripQuotes(url).replace(/\/+$/, '');
}

function parseArgs(raw) {
  const out = {};
  if (!raw) return out;
  if (typeof raw === 'object') return raw;
  for (const part of String(raw).split('&')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch (_) {
      out[k] = v;
    }
  }
  return out;
}

function parseSsidList(raw) {
  return stripQuotes(raw)
    .split(/[|;,\uff0c]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatTtl(sec) {
  if (sec === null || sec === undefined) return '永久';
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h > 0 ? `${h}h${m}m` : `${m}m`;
}

function formatClock(ts) {
  const d = new Date(ts * 1000);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

function signedHeaders(method, path, clientId, secret) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = makeNonce();
  const sig = hmacSha256Hex(secret, `${method.toUpperCase()}\n${path}\n${clientId}\n${ts}\n${nonce}`);
  return {
    'X-Client-Id': clientId,
    'X-Timestamp': ts,
    'X-Nonce': nonce,
    'X-Signature': sig,
  };
}

function httpRequest(method, url, headers, bodyObj, timeoutSec) {
  return new Promise((resolve) => {
    const req = {
      url,
      headers,
      timeout: timeoutSec || 6,
      policy: 'DIRECT',
    };
    if (method === 'POST') {
      req.headers = { ...headers, 'Content-Type': 'application/json' };
      req.body = JSON.stringify(bodyObj || {});
    }
    const fn = method === 'POST' ? $httpClient.post : $httpClient.get;
    fn(req, (err, resp, data) => {
      if (err) {
        resolve({ ok: false, error: String(err) });
        return;
      }
      const status = resp && (resp.status || resp.statusCode || 0);
      if (status >= 200 && status < 300) {
        try {
          resolve({ ok: true, status, data: JSON.parse(data) });
        } catch (e) {
          resolve({ ok: false, error: `JSON parse error: ${e.message}` });
        }
      } else {
        resolve({ ok: false, error: `HTTP ${status}` });
      }
    });
  });
}

async function callApi(endpoints, method, path, clientId, secret, bodyObj, timeoutSec) {
  let lastErr = '';
  for (const base of endpoints) {
    if (!base) continue;
    const headers = signedHeaders(method, path, clientId, secret);
    const res = await httpRequest(method, `${base}${path}`, headers, bodyObj, timeoutSec);
    if (res.ok) return { ok: true, endpoint: base, data: res.data };
    lastErr = `${base}: ${res.error}`;
  }
  return { ok: false, error: lastErr || '无可用接口' };
}

function getNetInfo() {
  const net = (typeof $network !== 'undefined' && $network) ? $network : {};
  const ssid = (net.wifi && net.wifi.ssid) ? String(net.wifi.ssid).trim() : '';
  const v4 = net.v4 || {};
  const localIp = v4.primaryAddress ? String(v4.primaryAddress).trim() : '';
  const iface = v4.primaryInterface ? String(v4.primaryInterface).trim() : '';
  const isCellular = iface.startsWith('pdp_ip');
  return { ssid, localIp, iface, isCellular };
}

async function detectHome(cfg) {
  const { ssid, localIp, iface, isCellular } = getNetInfo();

  if (ssid && cfg.homeSsids.length > 0 && cfg.homeSsids.includes(ssid)) {
    return { atHome: true, reason: `Wi-Fi(${ssid})`, ssid, localIp };
  }

  // Probe LAN endpoint on Wi-Fi or wired Mac ethernet (skip on cellular pdp_ip*)
  if (!isCellular && cfg.lanEndpoint) {
    const isLikelyHomeSubnet =
      localIp.startsWith('192.168.2.') ||
      localIp.startsWith('192.168.0.') ||
      (cfg.homeSsids.length === 0 && (ssid || localIp.startsWith('192.168.') || localIp.startsWith('10.')));
    if (isLikelyHomeSubnet) {
      const probe = await callApi([cfg.lanEndpoint], 'GET', '/api/whitelist', cfg.clientId, cfg.secret, null, 2);
      if (probe.ok) {
        const tag = ssid || (iface ? `有线(${iface})` : localIp);
        return { atHome: true, reason: `家里内网(${tag})`, ssid, localIp, snapshot: probe.data };
      }
    }
  }

  const label = isCellular ? '蜂窝网络' : (ssid ? `外部Wi-Fi(${ssid})` : `外部网络(${iface || 'WAN'})`);
  return { atHome: false, reason: label, ssid, localIp };
}

const STORAGE_KEY = 'nas_ip_knock_surge_state_v1';

function readCache() {
  try {
    const raw = $persistentStore.read(STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch (_) {
    return {};
  }
}

function writeCache(obj) {
  try {
    $persistentStore.write(JSON.stringify(obj), STORAGE_KEY);
  } catch (_) {}
}

function getConfig() {
  const args = parseArgs(typeof $argument !== 'undefined' ? $argument : '');
  const clean = (k, def) => {
    const v = stripQuotes(args[k]);
    return (v && !v.startsWith('{{{')) ? v : def;
  };
  return {
    mode: clean('mode', 'network').toLowerCase(),
    secret: clean('secret', ''),
    clientId: clean('client_id', 'surge-device'),
    homeSsids: parseSsidList(clean('home_ssids', '')),
    apiEndpoint: trimSlash(clean('api_endpoint', 'http://fn.rar.li:8861')),
    backupEndpoint: trimSlash(clean('backup_endpoint', 'http://pve.111143.xyz:8861')),
    lanEndpoint: trimSlash(clean('lan_endpoint', 'http://192.168.2.13:8861')),
    revokeOnHome: clean('revoke_on_home', 'true').toLowerCase() !== 'false',
    notifyOnChange: clean('notify_on_change', 'true').toLowerCase() !== 'false',
  };
}

function renderPanel(title, content, icon, color) {
  $done({
    title,
    content,
    icon: icon || 'shield.lefthalf.filled',
    'icon-color': color || '#3B82F6',
  });
}

(async () => {
  const cfg = getConfig();
  if (!cfg.secret) {
    if (cfg.mode === 'panel') {
      renderPanel('NAS 白名单', '请在 Surge 模块参数中填写 secret（API 签名密钥）', 'exclamationmark.shield', '#F59E0B');
    } else {
      $done();
    }
    return;
  }

  const cache = readCache();
  const net = await detectHome(cfg);
  const wanEndpoints = [cfg.apiEndpoint, cfg.backupEndpoint].filter(Boolean);

  // --- Home LAN branch ---
  if (net.atHome) {
    let revokedMsg = '';
    if (cfg.revokeOnHome && (cache.lastIp || cfg.mode === 'network' || cfg.mode === 'panel')) {
      const rev = await callApi([cfg.lanEndpoint, ...wanEndpoints], 'POST', '/api/revoke', cfg.clientId, cfg.secret, {}, 4);
      if (rev.ok && rev.data && rev.data.status === 'revoked' && rev.data.removed_ips.length > 0) {
        revokedMsg = `已回收外网 IP: ${rev.data.removed_ips.join(', ')}`;
        writeCache({ ...cache, atHome: true, lastIp: null, lastSyncAt: Math.floor(Date.now() / 1000) });
        if (cfg.notifyOnChange && cfg.mode !== 'panel') {
          $notification.post('NAS 白名单已回收', net.reason, revokedMsg);
        }
      } else if (rev.ok) {
        writeCache({ ...cache, atHome: true, lastIp: null, lastSyncAt: Math.floor(Date.now() / 1000) });
      }
    }

    if (cfg.mode === 'panel') {
      let snap = net.snapshot;
      if (!snap || revokedMsg) {
        const q = await callApi([cfg.lanEndpoint, ...wanEndpoints], 'GET', '/api/whitelist', cfg.clientId, cfg.secret, null, 5);
        if (q.ok) snap = q.data;
      }
      if (snap) {
        const clients = (snap.dynamic && snap.dynamic.clients) || [];
        const dynLines = clients.length
          ? clients.map((c) => `• ${c.client_id}: ${[c.v4, c.v6].filter(Boolean).join('/')} (${formatTtl(c.ttl_remaining)})`)
          : ['• 当前无外网动态 IP（已回收）'];
        const staticCnt = ((snap.static && snap.static.v4) || []).length;
        const lines = [
          `状态: ${net.reason} | 本机: ${snap.requester_ip}`,
          ...dynLines,
          `静态白名单: ${staticCnt} 条 | 放行端口: ${((snap.static && snap.static.tcp_ports) || []).join(',')}`,
          `刷新: ${formatClock(snap.server_time || Math.floor(Date.now() / 1000))}`,
        ];
        if (revokedMsg) lines.unshift(revokedMsg);
        renderPanel('NAS 白名单 · 家里内网', lines.join('\n'), 'checkmark.shield.fill', '#10B981');
      } else {
        renderPanel('NAS 白名单', '无法连接 NAS 接口', 'xmark.shield.fill', '#EF4444');
      }
      return;
    }

    $done();
    return;
  }

  // --- Outside Home branch ---
  const knockRes = await callApi(wanEndpoints, 'POST', '/api/knock', cfg.clientId, cfg.secret, { note: net.reason }, 7);
  if (!knockRes.ok) {
    if (cfg.mode === 'panel') {
      renderPanel('NAS 白名单 · 同步失败', `${net.reason}\n${knockRes.error}`, 'xmark.shield.fill', '#EF4444');
    } else {
      $done();
    }
    return;
  }

  const d = knockRes.data || {};
  if (d.status === 'added' || d.status === 'updated' || d.status === 'unchanged') {
    writeCache({
      atHome: false,
      lastIp: d.ip,
      lastStatus: d.status,
      lastSyncAt: Math.floor(Date.now() / 1000),
      endpoint: knockRes.endpoint,
    });
  }

  if (cfg.mode !== 'panel') {
    if (cfg.notifyOnChange && (d.status === 'added' || d.status === 'updated')) {
      const body = d.status === 'updated'
        ? `新 IP: ${d.ip}\n已清理旧 IP: ${d.previous_ip || '-'}`
        : `已放行全端口访问: ${d.ip}`;
      $notification.post(
        d.status === 'updated' ? 'NAS 白名单已更新' : 'NAS 白名单已放行',
        `${net.reason} · ${cfg.clientId}`,
        body
      );
    }
    $done();
    return;
  }

  // Panel mode: fetch full whitelist snapshot
  const wl = await callApi([knockRes.endpoint, ...wanEndpoints], 'GET', '/api/whitelist', cfg.clientId, cfg.secret, null, 5);
  if (wl.ok && wl.data) {
    const snap = wl.data;
    const clients = (snap.dynamic && snap.dynamic.clients) || [];
    const dynLines = clients.length
      ? clients.map((c) => `• ${c.client_id}: ${[c.v4, c.v6].filter(Boolean).join('/')} (${formatTtl(c.ttl_remaining)})`)
      : ['• 动态白名单为空'];
    const staticV4 = (snap.static && snap.static.v4) || [];
    const lines = [
      `本机 CN IP: ${d.ip || snap.requester_ip} (${d.status || 'ok'})`,
      ...dynLines,
      `静态白名单: ${staticV4.length} 条 | 刷新: ${formatClock(snap.server_time || Math.floor(Date.now() / 1000))}`,
    ];
    renderPanel('NAS 白名单 · 外网已放行', lines.join('\n'), 'checkmark.shield.fill', '#3B82F6');
  } else {
    renderPanel('NAS 白名单 · 已放行', `${net.reason}\n当前 IP: ${d.ip || '-'} (${d.status || 'ok'})`, 'checkmark.shield.fill', '#3B82F6');
  }
})().catch((e) => {
  if (typeof $argument === 'string' && $argument.includes('mode=panel')) {
    renderPanel('NAS 白名单 · 异常', String(e && e.message ? e.message : e), 'xmark.shield.fill', '#EF4444');
  } else {
    $done();
  }
});
