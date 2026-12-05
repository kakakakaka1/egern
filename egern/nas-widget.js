/**
 * Egern Home/Lock Screen Widget for NAS Dynamic Whitelist
 * Shows current network mode, active dynamic whitelist IPs, and static whitelist summary.
 */

// --- Pure JS SHA-256 & HMAC-SHA256 ---
function utf8ToBytes(str) {
  const bytes = [];
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c < 0x80) bytes.push(c);
    else if (c < 0x800) bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(++i);
      const cp = 0x10000 + (((c & 0x3ff) << 10) | (next & 0x3ff));
      bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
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
  for (let i = 0; i < 64; i++) { oPad[i] = key[i] ^ 0x5c; iPad[i] = key[i] ^ 0x36; }
  const digest = sha256Bytes(oPad.concat(sha256Bytes(iPad.concat(utf8ToBytes(msgStr)))));
  return digest.map((b) => b.toString(16).padStart(2, '0')).join('');
}

function makeNonce() {
  return `${Date.now().toString(36)}${Math.floor(Math.random() * 1e12).toString(36)}`.padEnd(12, '0');
}

function trimSlash(u) {
  return String(u || '').trim().replace(/\/+$/, '');
}

function formatTtl(sec) {
  if (sec === null || sec === undefined) return '永久';
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h > 0 ? `${h}h${m}m` : `${m}m`;
}

function formatClock(ts) {
  const d = new Date(ts * 1000);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

async function signedGet(ctx, endpoints, path, clientId, secret) {
  let lastErr = '';
  for (const base of endpoints) {
    if (!base) continue;
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = makeNonce();
    const sig = hmacSha256Hex(secret, `GET\n${path}\n${clientId}\n${ts}\n${nonce}`);
    try {
      const resp = await ctx.http.get(`${base}${path}`, {
        policy: 'DIRECT',
        timeout: 4500,
        headers: {
          'X-Client-Id': clientId,
          'X-Timestamp': ts,
          'X-Nonce': nonce,
          'X-Signature': sig,
        },
      });
      if (resp.status >= 200 && resp.status < 300) {
        return { ok: true, endpoint: base, data: await resp.json() };
      }
      lastErr = `HTTP ${resp.status}`;
    } catch (e) {
      lastErr = e && e.message ? e.message : '连接超时';
    }
  }
  return { ok: false, error: lastErr || '无法连接 NAS' };
}

export default async function (ctx) {
  const env = ctx.env || {};
  const secret = String(env.API_SECRET || '').trim();
  const clientId = String(env.CLIENT_ID || 'iphone').trim() || 'iphone';
  const apiEndpoint = trimSlash(env.API_ENDPOINT || 'http://fn.rar.li:8861');
  const backupEndpoint = trimSlash(env.BACKUP_ENDPOINT || 'http://pve.111143.xyz:8861');
  const lanEndpoint = trimSlash(env.LAN_ENDPOINT || 'http://192.168.2.13:8861');
  const homeSsids = String(env.HOME_SSIDS || '').split(',').map((s) => s.trim()).filter(Boolean);

  const nextRefresh = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  const bg = { light: '#FFFFFF', dark: '#14161A' };
  const fg = { light: '#111827', dark: '#F3F4F6' };
  const muted = { light: '#6B7280', dark: '#9CA3AF' };

  if (!secret) {
    return {
      type: 'widget',
      backgroundColor: bg,
      padding: 14,
      refreshAfter: nextRefresh,
      children: [
        { type: 'text', text: 'NAS 白名单', font: { size: 15, weight: 'bold' }, textColor: fg },
        { type: 'spacer', length: 8 },
        { type: 'text', text: '请在模块 Env 填入 API_SECRET', font: { size: 12 }, textColor: '#F59E0B' },
      ],
    };
  }

  const ssid = (ctx.device && ctx.device.wifi && ctx.device.wifi.ssid) ? String(ctx.device.wifi.ssid).trim() : '';
  const preferLan = Boolean(ssid && (homeSsids.length === 0 || homeSsids.includes(ssid)));
  const endpoints = preferLan
    ? [lanEndpoint, apiEndpoint, backupEndpoint]
    : [apiEndpoint, backupEndpoint, lanEndpoint];

  const res = await signedGet(ctx, endpoints, '/api/whitelist', clientId, secret);

  if (!res.ok) {
    return {
      type: 'widget',
      backgroundColor: bg,
      padding: 14,
      refreshAfter: nextRefresh,
      children: [
        { type: 'text', text: 'NAS 白名单', font: { size: 15, weight: 'bold' }, textColor: fg },
        { type: 'spacer', length: 6 },
        { type: 'text', text: '连接失败', font: { size: 13, weight: 'semibold' }, textColor: '#EF4444' },
        { type: 'text', text: res.error, font: { size: 11 }, textColor: muted },
      ],
    };
  }

  const snap = res.data || {};
  const clients = (snap.dynamic && snap.dynamic.clients) || [];
  const staticV4 = (snap.static && snap.static.v4) || [];
  const tcpPorts = (snap.static && snap.static.tcp_ports) || [];
  const isLan = res.endpoint === lanEndpoint || String(snap.requester_ip || '').startsWith('192.168.');
  const badgeText = isLan ? '家里内网' : '外网直连';
  const badgeColor = isLan ? '#10B981' : '#3B82F6';
  const family = ctx.widgetFamily || 'systemMedium';

  if (family === 'accessoryRectangular') {
    const first = clients[0];
    const ipText = first ? [first.v4, first.v6].filter(Boolean).join('/') : '无动态IP';
    return {
      type: 'widget',
      refreshAfter: nextRefresh,
      children: [
        { type: 'text', text: `NAS · ${badgeText}`, font: { size: 12, weight: 'bold' } },
        { type: 'text', text: ipText, font: { size: 12 } },
        { type: 'text', text: `动态:${clients.length} 静态:${staticV4.length}`, font: { size: 10 } },
      ],
    };
  }

  const maxRows = family === 'systemSmall' ? 2 : family === 'systemLarge' ? 8 : 3;
  const rows = [];

  if (clients.length === 0) {
    rows.push({
      type: 'text',
      text: '当前无外网动态 IP（已回收）',
      font: { size: 12 },
      textColor: '#10B981',
    });
  } else {
    for (const c of clients.slice(0, maxRows)) {
      const ips = [c.v4, c.v6].filter(Boolean).join(' / ');
      rows.push({
        type: 'text',
        text: `${c.client_id}  ${ips}  (${formatTtl(c.ttl_remaining)})`,
        font: { size: 12, weight: 'medium' },
        textColor: fg,
        maxLines: 1,
      });
    }
    if (clients.length > maxRows) {
      rows.push({
        type: 'text',
        text: `另有 ${clients.length - maxRows} 条动态白名单...`,
        font: { size: 11 },
        textColor: muted,
      });
    }
  }

  const extraStatic = [];
  if (family !== 'systemSmall') {
    const publicStatic = staticV4.filter((x) => !x.startsWith('10.') && !x.startsWith('172.16.') && !x.startsWith('192.168.'));
    extraStatic.push({
      type: 'text',
      text: `静态公网(${publicStatic.length}): ${publicStatic.slice(0, family === 'systemLarge' ? 6 : 3).join(', ') || '无'}`,
      font: { size: 11 },
      textColor: muted,
      maxLines: family === 'systemLarge' ? 2 : 1,
    });
  }

  return {
    type: 'widget',
    backgroundColor: bg,
    padding: 14,
    refreshAfter: nextRefresh,
    children: [
      {
        type: 'stack',
        direction: 'row',
        alignItems: 'center',
        children: [
          { type: 'text', text: 'NAS 白名单', font: { size: 15, weight: 'bold' }, textColor: fg },
          { type: 'spacer' },
          { type: 'text', text: badgeText, font: { size: 11, weight: 'semibold' }, textColor: badgeColor },
        ],
      },
      { type: 'spacer', length: 8 },
      ...rows,
      ...extraStatic,
      { type: 'spacer' },
      {
        type: 'stack',
        direction: 'row',
        alignItems: 'center',
        children: [
          {
            type: 'text',
            text: `本机: ${snap.requester_ip || '-'}`,
            font: { size: 10 },
            textColor: muted,
            maxLines: 1,
          },
          { type: 'spacer' },
          {
            type: 'text',
            text: `端口:${tcpPorts.join(',') || '-'} · ${formatClock(snap.server_time || Math.floor(Date.now() / 1000))}`,
            font: { size: 10 },
            textColor: muted,
            maxLines: 1,
          },
        ],
      },
    ],
  };
}
