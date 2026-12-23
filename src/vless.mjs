import { isIP } from 'node:net';

const XRAY_SHADOWSOCKS_METHODS = new Set([
  '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305',
  'aes-128-gcm', 'aes-256-gcm', 'chacha20-poly1305', 'chacha20-ietf-poly1305',
  'xchacha20-poly1305', 'xchacha20-ietf-poly1305',
]);

function shadowsocksIssue(config) {
  const outbound = config.outbound;
  const server = outbound?.settings?.servers?.[0] || {};
  const method = String(config.params?.method || server.method || '').trim().toLowerCase();
  const plugin = config.params?.plugin || server.plugin || server.pluginOpts || server.plugin_opts;
  if (plugin) return 'این لینک Shadowsocks از plugin استفاده می‌کند و Xray آن را مستقیم پشتیبانی نمی‌کند.';
  if (!XRAY_SHADOWSOCKS_METHODS.has(method)) {
    return `روش رمزنگاری Shadowsocks «${method || 'نامشخص'}» در Xray پشتیبانی نمی‌شود.`;
  }
  return '';
}

function ipv4Number(address) {
  const parts = address.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return parts.reduce((value, part) => ((value << 8) | part) >>> 0, 0);
}

export function isPublicAddress(address) {
  const family = isIP(address);
  if (family === 4) {
    const value = ipv4Number(address);
    const blocked = [
      ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
      ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
      ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
      ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
    ];
    return value !== null && !blocked.some(([network, bits]) => {
      const base = ipv4Number(network);
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
      return (value & mask) === (base & mask);
    });
  }
  if (family !== 6) return false;
  const value = address.toLowerCase().split('%')[0];
  const mapped = value.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPublicAddress(mapped[1]);
  if (value === '::' || value === '::1') return false;
  if (/^(fc|fd|fe[89ab]|ff)/.test(value)) return false;
  if (value.startsWith('2001:db8:') || value === '2001:db8') return false;
  return true;
}

function decodeBase64(text) {
  const normalized = text.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  return Buffer.from(normalized + '='.repeat((4 - normalized.length % 4) % 4), 'base64').toString('utf8');
}

function stripRemovedAllowInsecure(value) {
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(stripRemovedAllowInsecure);
  const cleaned = {};
  for (const [key, child] of Object.entries(value)) {
    if (key === 'allowInsecure') continue;
    cleaned[key] = stripRemovedAllowInsecure(child);
  }
  return cleaned;
}

function parseXrayOutbound(outbound, index = 0) {
  if (!outbound || typeof outbound !== 'object') return null;
  const xrayProtocol = String(outbound.protocol || '').toLowerCase();
  const protocol = xrayProtocol === 'hysteria' ? 'hysteria2' : xrayProtocol;
  if (!['vless','vmess','trojan','shadowsocks','hysteria2','wireguard','masque'].includes(protocol)) return null;
  const settings = outbound.settings || {};
  let host = '', port = 0, user = '';
  const first = settings.vnext?.[0] || settings.servers?.[0] || {};
  if (protocol === 'wireguard') {
    const endpoint = settings.peers?.[0]?.endpoint || settings.endpoint || '';
    const match = String(endpoint).match(/^\[([^\]]+)\]:(\d+)$/) || String(endpoint).match(/^(.+):(\d+)$/);
    if (match) { host = match[1]; port = Number(match[2]); }
    else { host = settings.address || ''; port = Number(settings.port || 0); }
  } else {
    host = settings.address || first.address || '';
    port = Number(settings.port || first.port || 0);
  }
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  const stream = outbound.streamSettings || {};
  // Xray rejects public Trojan outbounds without TLS during core startup.
  // Drop these at import time so they never enter scans or search results.
  if (protocol === 'trojan' && String(stream.security || '').toLowerCase() !== 'tls') return null;
  const userRecord = first.users?.[0] || {};
  user = userRecord.id || userRecord.password || settings.password || '';
  const uri = 'xray-json:' + encodeURIComponent(JSON.stringify(outbound));
  return {
    uri, protocol, host, port, name: String(outbound.tag || `${host}:${port}`),
    uuid: user, params: { id:user, encryption:userRecord.security || 'auto', alterId:Number(userRecord.alterId || 0) },
    security: String(stream.security || (protocol === 'wireguard' ? 'WireGuard' : protocol === 'masque' ? 'TLS' : '')),
    transport: protocol === 'wireguard' ? 'WireGuard / UDP' : protocol === 'masque' ? 'MASQUE / HTTP3' : transportLabel(stream.network || 'tcp'),
    // Recent Xray releases reject the removed allowInsecure option outright.
    // Dropping it keeps normal certificate verification enabled.
    outbound: stripRemovedAllowInsecure(outbound), index,
  };
}

export function parseSubscription(input) {
  let text = String(input || '').trim();
  if (!/(?:vless|vmess|trojan|ss|hysteria2|hy2):\/\//i.test(text) && !/^\s*[\[{]/.test(text) && text.length < 2_500_000) {
    try {
      const decoded = decodeBase64(text);
      if (/(?:vless|vmess|trojan|ss|hysteria2|hy2):\/\//i.test(decoded) || /^\s*[\[{]/.test(decoded)) text = decoded;
    } catch {}
  }
  try {
    const document = JSON.parse(text);
    const outbounds = Array.isArray(document) ? document : Array.isArray(document.outbounds) ? document.outbounds : [document];
    const parsed = outbounds.map((outbound,index) => parseXrayOutbound(outbound,index)).filter(Boolean);
    if (parsed.length) return parsed;
  } catch {}
  const configs = [];
  const seen = new Set();
  for (const line of text.split(/\r?\n/)) {
    const uri = line.trim();
    if (uri.startsWith('xray-json:')) {
      try {
        const config = parseXrayOutbound(JSON.parse(decodeURIComponent(uri.slice('xray-json:'.length))));
        if (config && !seen.has(uri)) { config.uri = uri; seen.add(uri); configs.push(config); }
      } catch {}
      continue;
    }
    if (!/^(?:vless|vmess|trojan|ss|hysteria2|hy2):\/\//i.test(uri) || seen.has(uri)) continue;
    seen.add(uri);
    try {
      if (/^ss:\/\//i.test(uri)) {
        const config = parseShadowsocks(uri);
        if (config) configs.push(config);
        continue;
      }
      if (/^vmess:\/\//i.test(uri)) {
        const body = decodeURIComponent(uri.slice(uri.indexOf('//') + 2).split('#')[0]);
        const data = JSON.parse(decodeBase64(body));
        const host = String(data.add || data.address || '');
        const port = Number(data.port);
        const id = String(data.id || '');
        if (!host || !id || !Number.isInteger(port) || port < 1 || port > 65535) continue;
        const network = String(data.net || data.type || 'tcp').toLowerCase();
        const security = String(data.security || (data.tls ? 'tls' : 'none')).toLowerCase();
        const params = { type:network, sni:data.sni || data.host || host, host:data.host || '', path:data.path || '', fp:data.fp || '', alpn:data.alpn || '', alterId:Number(data.aid || 0), encryption:data.scy || 'auto' };
        const name = decodeURIComponent(uri.split('#')[1] || data.ps || `${host}:${port}`);
        configs.push({ uri, protocol:'vmess', transport:transportLabel(network), host, port, uuid:id, security, params, name });
        continue;
      }
      const parsed = new URL(uri);
      const entries = [...parsed.searchParams.entries()];
      const getParam = (...names) => {
        for (const name of names) {
          const value = entries.find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];
          if (value) return value;
        }
        return '';
      };
      const host = parsed.hostname.replace(/^\[|\]$/g, '');
      const port = Number(parsed.port);
      if (!host || !port || port < 1 || port > 65535) continue;
      if (parsed.protocol === 'hysteria2:' || parsed.protocol === 'hy2:') {
        const auth = decodeURIComponent(parsed.username || '') + (parsed.password ? ':' + decodeURIComponent(parsed.password) : '');
        if (!auth) continue;
        const params = Object.fromEntries(parsed.searchParams.entries());
        params.sni = getParam('sni', 'servername', 'server_name') || host;
        params.insecure = ['1', 'true', 'yes'].includes(getParam('insecure').toLowerCase());
        params.obfs = getParam('obfs').toLowerCase();
        params.obfsPassword = getParam('obfs-password', 'obfs_password');
        params.auth = auth;
        params.type = 'hysteria2';
        const name = parsed.hash ? decodeURIComponent(parsed.hash.slice(1)) : host + ':' + port;
        configs.push({ uri, protocol:'hysteria2', transport:'Hysteria2 / QUIC', host, port, security:'tls', params, name });
        continue;
      }
      if (parsed.protocol === 'trojan:') {
        const password = decodeURIComponent(parsed.username || parsed.password || '');
        if (!password) continue;
        const network = getParam('type','network') || 'tcp';
        const security = (getParam('security') || 'tls').toLowerCase();
        if (security !== 'tls') continue;
        const params = Object.fromEntries(parsed.searchParams.entries());
        params.type = network; params.password = password;
        params.sni = getParam('sni','serverName','server_name') || host;
        params.fp = getParam('fp','fingerprint') || 'chrome';
        params.host = getParam('host'); params.path = getParam('path') || '/';
        params.serviceName = getParam('serviceName','service_name');
        const name = parsed.hash ? decodeURIComponent(parsed.hash.slice(1)) : host + ':' + port;
        configs.push({ uri, protocol:'trojan', transport:transportLabel(network), host, port, security, params, name });
        continue;
      }
      const uuid = decodeURIComponent(parsed.username);
      const security = getParam('security').toLowerCase();
      if (parsed.protocol !== 'vless:' || !uuid || !['tls','reality'].includes(security)) continue;
      const params = Object.fromEntries(parsed.searchParams.entries());
      params.type = getParam('type', 'network') || 'tcp';
      params.sni = getParam('sni', 'serverName', 'server_name');
      params.fp = getParam('fp', 'fingerprint');
      params.pbk = getParam('pbk', 'publicKey', 'public_key', 'realityPublicKey', 'reality_public_key');
      params.sid = getParam('sid', 'shortId', 'short_id');
      params.spx = getParam('spx', 'spiderX', 'spider_x');
      if (security === 'reality' && !params.pbk) continue;
      const name = parsed.hash ? decodeURIComponent(parsed.hash.slice(1)) : host + ':' + port;
      const network = params.type.toLowerCase() === 'raw' ? 'tcp' : params.type.toLowerCase();
      configs.push({ uri, protocol:'vless', transport:transportLabel(network), host, port, uuid, security, params, name });
    } catch {}
  }
  return configs;
}
function parseShadowsocks(uri) {
  const body = uri.slice(uri.indexOf('//') + 2);
  const hashAt = body.indexOf('#');
  const name = hashAt >= 0 ? decodeURIComponent(body.slice(hashAt + 1)) : '';
  const withoutHash = hashAt >= 0 ? body.slice(0, hashAt) : body;
  const queryAt = withoutHash.indexOf('?');
  const rawMain = queryAt >= 0 ? withoutHash.slice(0, queryAt) : withoutHash;
  const query = new URLSearchParams(queryAt >= 0 ? withoutHash.slice(queryAt + 1) : '');
  let method = '', password = '', host = '', port = 0;
  const at = rawMain.lastIndexOf('@');
  if (at >= 0) {
    const authPart = rawMain.slice(0, at);
    const addressPart = rawMain.slice(at + 1);
    const decodedAuth = decodeURIComponent(authPart);
    if (decodedAuth.includes(':')) {
      const colon = decodedAuth.indexOf(':');
      method = decodedAuth.slice(0, colon);
      password = decodedAuth.slice(colon + 1);
    } else {
      const legacy = decodeBase64(decodedAuth);
      const colon = legacy.indexOf(':');
      if (colon < 0) return null;
      method = legacy.slice(0, colon);
      password = legacy.slice(colon + 1);
    }
    const address = new URL('ss://' + addressPart);
    host = address.hostname.replace(/^\[|\]$/g, '');
    port = Number(address.port);
  } else {
    const legacy = decodeBase64(rawMain);
    const match = legacy.match(/^([^:]+):(.+)@(.+):(\d+)$/);
    if (!match) return null;
    [, method, password, host, port] = match;
    port = Number(port);
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  }
  if (!method || !password || !host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  const params = { method, password, plugin: query.get('plugin') || '' };
  return {
    uri, protocol: 'shadowsocks', transport: 'TCP + UDP', host, port,
    security: method, params, name: name || host + ':' + port,
  };
}

function transportLabel(network) {
  return ({ tcp: 'TCP (Raw)', ws: 'WS', grpc: 'gRPC', xhttp: 'XHTTP', httpupgrade: 'HTTPUpgrade', hysteria: 'Hysteria2 / QUIC' })[network] || network.toUpperCase();
}

function buildOutbound(config, tag) {
  if (config.protocol === 'shadowsocks') {
    const issue = shadowsocksIssue(config);
    if (issue) throw new Error(issue);
  }
  if (config.outbound) {
    const outbound = { ...structuredClone(config.outbound), tag: String(tag || config.outbound.tag || config.name) };
    const stream = outbound.streamSettings;
    if (stream?.security === 'reality' && !['tcp','raw','xhttp','grpc'].includes(String(stream.network || 'tcp').toLowerCase())) {
      throw new Error('REALITY فقط با RAW، XHTTP و gRPC پشتیبانی می‌شود.');
    }
    const settings = outbound.settings || {};
    if (['vless', 'vmess'].includes(outbound.protocol) && Array.isArray(settings.vnext)) {
      const server = settings.vnext[0];
      const user = server?.users?.[0];
      if (settings.vnext.length !== 1 || server?.users?.length !== 1 || !user) throw new Error('ساختار چندکاربرهٔ outbound پشتیبانی نمی‌شود.');
      const { vnext, ...rest } = settings;
      outbound.settings = { ...rest, ...user, address: server.address, port: server.port };
    } else if (['trojan', 'shadowsocks'].includes(outbound.protocol) && Array.isArray(settings.servers)) {
      if (settings.servers.length !== 1) throw new Error('ساختار چندمقصدی outbound پشتیبانی نمی‌شود.');
      const { servers, ...rest } = settings;
      outbound.settings = { ...rest, ...servers[0] };
    }
    return outbound;
  }
  const q = config.params || {};
  const outboundTag = String(tag || config.name || `${config.host}:${config.port}`);
  if (config.protocol === 'shadowsocks') {
    return { tag:outboundTag, protocol:'shadowsocks', settings:{ address:config.host, port:config.port, method:q.method, password:q.password } };
  }
  if (config.protocol === 'hysteria2') {
    const streamSettings = { network:'hysteria', security:'tls', tlsSettings:{ serverName:q.sni || config.host }, hysteriaSettings:{ version:2, auth:q.auth, udpIdleTimeout:60 } };
    if (q.obfs) {
      if (q.obfs !== 'salamander' || !q.obfsPassword) throw new Error('نوع یا رمز obfuscation این Hysteria2 پشتیبانی نمی‌شود.');
      streamSettings.finalmask = { udp:[{ type:'salamander', settings:{ password:q.obfsPassword } }] };
    }
    return { tag:outboundTag, protocol:'hysteria', settings:{ version:2, address:config.host, port:config.port }, streamSettings };
  }
  if (!['vless','vmess','trojan'].includes(config.protocol)) throw new Error('این پروتکل در ورودی متنی پشتیبانی نمی‌شود؛ فایل JSON خروجی Xray را وارد کن.');
  let network = String(q.type || 'tcp').toLowerCase();
  if (network === 'raw') network = 'tcp';
  if (!['tcp','ws','grpc','httpupgrade','xhttp'].includes(network)) throw new Error('این نوع انتقال در نسخهٔ فعلی Xray پشتیبانی نمی‌شود.');
  const security = String(config.security || 'tls').toLowerCase();
  if (security === 'reality' && !['tcp', 'xhttp', 'grpc'].includes(network)) {
    throw new Error('REALITY فقط با RAW، XHTTP و gRPC پشتیبانی می‌شود.');
  }
  const stream = { network, security };
  const serverName = q.sni || config.host;
  if (security === 'tls') stream.tlsSettings = { serverName, fingerprint:q.fp || 'chrome' };
  else if (security === 'reality') stream.realitySettings = { serverName, fingerprint:q.fp || 'chrome', publicKey:q.pbk || '', shortId:q.sid || '', spiderX:q.spx || '/' };
  else if (security !== 'none') throw new Error('نوع رمزنگاری این کانفیگ پشتیبانی نمی‌شود.');
  if (q.alpn && ['tls','reality'].includes(security)) {
    stream[security === 'reality' ? 'realitySettings' : 'tlsSettings'].alpn = String(q.alpn).split(',');
  }
  if (network === 'tcp') {
    const headerType = String(q.headerType || 'none').trim().toLowerCase();
    if (!['none', 'http'].includes(headerType)) throw new Error('نوع سربرگ TCP این کانفیگ پشتیبانی نمی‌شود.');
    stream.tcpSettings = { header:{ type:headerType } };
  }
  else if (network === 'ws') stream.wsSettings = { path:q.path || '/', headers:q.host ? { Host:q.host } : {} };
  else if (network === 'grpc') stream.grpcSettings = { serviceName:q.serviceName || q.path || '', authority:q.authority || '' };
  else if (network === 'httpupgrade') stream.httpupgradeSettings = { path:q.path || '/', host:q.host || '' };
  else if (network === 'xhttp') stream.xhttpSettings = { path:q.path || '/', host:q.host || '', mode:q.mode || 'auto' };
  let settings;
  if (config.protocol === 'vless') settings = { address:config.host, port:config.port, id:config.uuid, encryption:q.encryption || 'none', ...(q.flow ? {flow:q.flow} : {}) };
  else if (config.protocol === 'vmess') {
    if (!/^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i.test(String(config.uuid || ''))) {
      throw new Error('شناسهٔ VMess باید UUID معتبر باشد.');
    }
    settings = { address:config.host, port:config.port, id:config.uuid, security:q.encryption || 'auto' };
  }
  else settings = { address:config.host, port:config.port, password:q.password };
  return { tag:outboundTag, protocol:config.protocol, settings, streamSettings:stream };
}
export function buildXrayConfig(config, socksPort) {
  const inboundTag = 'probe-in';
  const outboundTag = 'probe-out';
  return {
    log: { loglevel: 'none' },
    inbounds: [{
      tag: inboundTag,
      listen: '127.0.0.1',
      port: socksPort,
      protocol: 'socks',
      settings: { auth: 'noauth', udp: false },
    }],
    outbounds: [buildOutbound(config, outboundTag)],
    routing: { rules: [{ type: 'field', inboundTag: [inboundTag], outboundTag }] },
  };
}

export function buildXrayBatchConfig(configs, socksPorts) {
  if (configs.length !== socksPorts.length || !configs.length) throw new Error('Invalid Xray batch.');
  const inbounds = [];
  const outbounds = [];
  const rules = [];
  for (let index = 0; index < configs.length; index += 1) {
    const inboundTag = `probe-in-${index}`;
    const outboundTag = `probe-out-${index}`;
    inbounds.push({
      tag: inboundTag,
      listen: '127.0.0.1',
      port: socksPorts[index],
      protocol: 'socks',
      settings: { auth: 'noauth', udp: false },
    });
    outbounds.push(buildOutbound(configs[index], outboundTag));
    rules.push({ type: 'field', inboundTag: [inboundTag], outboundTag });
  }
  return { log: { loglevel: 'none' }, inbounds, outbounds, routing: { rules } };
}

export function toPanelOutbound(config, tag = config.name) {
  return buildOutbound(config, String(tag || config.name || `${config.host}:${config.port}`));
}
