'use strict';
/*
 * probe.js — v3.4 L4 live-probe serverless endpoint (Vercel-style handler).
 *
 * FIXED TARGETS ONLY: every URL this probe fetches is hard-coded in this
 * file (DEFAULT_ECHO_ENDPOINTS, DEFAULT_DOH_URL, DEFAULT_PLATFORMS). The
 * HTTP request supplies ONLY a proxy URL — never a target URL — so this
 * endpoint cannot be turned into an open proxy / SSRF relay.
 *
 * CREDENTIAL HANDLING: a submitted proxy URL may embed credentials
 * (scheme://user:pass@host:port). They live in this process's memory for
 * the duration of a single probe() call, solely to authenticate to the
 * proxy the user supplied. They are NEVER logged, persisted, or returned:
 * every response and error carries only { scheme, host, port } for the
 * proxy, validation errors are generic (the submitted URL is never
 * echoed), and all engine error strings pass through scrubText(), which
 * strips passwords and userinfo.
 *
 * ABUSE LIMITS (in-memory, per serverless instance):
 * - Cooldown: one probe per source key (first x-forwarded-for hop, else
 *   socket remoteAddress) per 20 seconds -> 429 {error:'cooldown',
 *   retryAfterSec}.
 * - Concurrency: at most 3 probes running in this instance -> 429.
 * - Request body hard-capped at 4096 bytes -> 413.
 *
 * TIME BUDGET: the handler runs probe() with totalTimeoutMs 25000 and
 * requestTimeoutMs 6000, so one invocation stays within ~25s.
 *
 * ENGINE NOTES (unchanged from v3.2): zero dependencies (Node stdlib
 * only). Hand-rolled HTTP-proxy client (CONNECT tunnel for https targets,
 * absolute-URI form for http targets; Basic Proxy-Authorization) and
 * hand-rolled SOCKS5 client (RFC 1928 CONNECT with ATYP 0x03 domain name
 * so the PROXY resolves DNS; RFC 1929 username/password auth). Through the
 * proxy it fetches: (1) exit IP from >= 2 echo endpoints -> exitIps[] +
 * consistency flag; (2) DNS signal via dns.google DoH TXT lookup of
 * o-o.myaddr.l.google.com -> resolver egress IP (+ optional ECS) — a
 * resolver/exit mismatch is a HINT, not proof of a leak; (3) platform
 * reachability for ChatGPT / Claude / TikTok / Google Search / Netflix
 * with conservative verdicts: a 403 to a scripted request is NOT proof of
 * blocking (datacenter/script fingerprinting produces 403s routinely);
 * only explicit region-block pages/redirects count as region-blocked,
 * everything else ambiguous is 'inconclusive'.
 */

const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');

// ---------------------------------------------------------------------------
// Constants / defaults
// ---------------------------------------------------------------------------

const DEFAULT_REQUEST_TIMEOUT_MS = 8000;
const DEFAULT_TOTAL_TIMEOUT_MS = 40000;
const MAX_BODY_BYTES = 256 * 1024; // we only need status + markers, not pages
const MAX_REDIRECTS = 3;
const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const DEFAULT_ECHO_ENDPOINTS = [
  'https://api.ipify.org?format=json',
  'https://ipinfo.io/ip',
];

const DEFAULT_DOH_URL =
  'https://dns.google/resolve?name=o-o.myaddr.l.google.com&type=TXT';

const DEFAULT_PLATFORMS = [
  { platform: 'ChatGPT', url: 'https://chatgpt.com/' },
  { platform: 'Claude', url: 'https://claude.ai/' },
  { platform: 'TikTok', url: 'https://www.tiktok.com/' },
  { platform: 'Google Search', url: 'https://www.google.com/search?q=test' },
  { platform: 'Netflix', url: 'https://www.netflix.com/' },
];

// Explicit region-block markers. Only these (or a redirect to a known
// region/unsupported page) may produce a 'region-blocked' verdict.
const REGION_BLOCK_MARKERS = [
  'not available in your country',
  'not available in your region',
  "isn't available in your country",
  'is not available in your country',
  'unsupported country',
  'unsupported region',
  'this service is not available in your',
  'chatgpt is not available in your country',
  'claude is not available in your country',
  'available in your country or region',
  // TikTok region-restriction markers seen on its web surfaces:
  'tiktok is not available in your country',
  'this content is not available in your region',
];

// ---------------------------------------------------------------------------
// Proxy URL parsing + credential scrubbing
// ---------------------------------------------------------------------------

/**
 * Parse a proxy URL. Returns { scheme, host, port, username, password }.
 * username/password are for in-memory auth use ONLY — never return them
 * from probe() or put them in an error.
 * Throws an Error whose message contains scheme+host+port only.
 */
function parseProxyUrl(proxyUrl) {
  if (typeof proxyUrl !== 'string' || proxyUrl.length === 0) {
    throw new Error('probe: proxyUrl must be a non-empty string');
  }
  let u;
  try {
    u = new URL(proxyUrl);
  } catch (_) {
    // Do NOT echo the raw URL: it may embed credentials.
    throw new Error('probe: proxyUrl is not a parseable URL');
  }
  const scheme = u.protocol.replace(/:$/, '').toLowerCase();
  const host = u.hostname;
  let port = u.port ? Number(u.port) : NaN;

  if (scheme === 'https') {
    throw new Error(
      `probe: https:// proxies (proxy connection itself over TLS) are not supported ` +
        `by this module; use http:// or socks5:// (target ${host}:${port || 443})`
    );
  }
  if (scheme !== 'http' && scheme !== 'socks5' && scheme !== 'socks5h') {
    throw new Error(
      `probe: unsupported proxy scheme "${scheme}" for ${host || '?'}:${port || '?'} ` +
        `(supported: http://, socks5://)`
    );
  }
  if (!host) {
    throw new Error(`probe: proxy URL has no host (scheme ${scheme})`);
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    port = scheme === 'http' ? 8080 : 1080;
  }
  let username = '';
  let password = '';
  try {
    username = u.username ? decodeURIComponent(u.username) : '';
    password = u.password ? decodeURIComponent(u.password) : '';
  } catch (_) {
    username = u.username || '';
    password = u.password || '';
  }
  return { scheme: scheme === 'socks5h' ? 'socks5' : scheme, host, port, username, password };
}

/** Public, credential-free label for a parsed proxy: scheme://host:port. */
function scrubProxyLabel(proxy) {
  return `${proxy.scheme}://${proxy.host}:${proxy.port}`;
}

/**
 * Remove a raw password (and any userinfo) from arbitrary text before it is
 * allowed into an error message.
 */
function scrubText(text, proxy) {
  let out = String(text == null ? '' : text);
  if (proxy) {
    if (proxy.password) out = out.split(proxy.password).join('***');
    if (proxy.username) {
      // Only scrub "user:pass@" style userinfo, not bare usernames in prose.
      out = out.split(`${proxy.username}:`).join('***:');
    }
    // Generic userinfo pattern scheme://anything@host -> scheme://***@host
    out = out.replace(/([a-z][a-z0-9+.-]*):\/\/[^/@\s]+@/gi, '$1://***@');
  }
  return out;
}

function safeError(err, proxy) {
  const msg = err && err.message ? err.message : String(err);
  return scrubText(msg, proxy);
}

// ---------------------------------------------------------------------------
// Small socket helpers
// ---------------------------------------------------------------------------

function connectTcp(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        reject(new Error(`TCP connect to ${host}:${port} timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);
    socket.once('connect', () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve(socket);
      }
    });
    socket.once('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
  });
}

/** Read exactly n bytes from a socket (with an initial buffered chunk). */
function makeReader(socket, initial) {
  let buf = initial && initial.length ? initial : Buffer.alloc(0);
  const waiters = [];
  let closed = false;
  let closeError = null;

  function pump() {
    while (waiters.length && buf.length >= waiters[0].n) {
      const w = waiters.shift();
      const out = buf.subarray(0, w.n);
      buf = buf.subarray(w.n);
      w.resolve(out);
    }
    if (closed) {
      while (waiters.length) {
        const w = waiters.shift();
        w.reject(closeError || new Error('socket closed while reading'));
      }
    }
  }
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    pump();
  });
  socket.on('error', (err) => {
    closed = true;
    closeError = err;
    pump();
  });
  socket.on('close', () => {
    closed = true;
    pump();
  });
  return {
    read(n) {
      return new Promise((resolve, reject) => {
        waiters.push({ n, resolve, reject });
        pump();
      });
    },
    rest() {
      return buf;
    },
    detach() {
      socket.removeAllListeners('data');
      socket.removeAllListeners('error');
      socket.removeAllListeners('close');
      return buf;
    },
  };
}

function withTimeout(promise, timeoutMs, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`${label} timed out after ${timeoutMs}ms`)),
      timeoutMs
    );
    if (timer.unref) timer.unref();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// ---------------------------------------------------------------------------
// SOCKS5 client (RFC 1928 + RFC 1929)
// ---------------------------------------------------------------------------

/**
 * Open a TCP connection to targetHost:targetPort through a SOCKS5 proxy.
 * The target is sent as ATYP 0x03 (domain name) whenever it is not an IP
 * literal, so the PROXY resolves DNS (socks5h semantics — no local leak).
 * Resolves to a connected net.Socket.
 */
async function socks5Connect(proxy, targetHost, targetPort, timeoutMs) {
  const socket = await connectTcp(proxy.host, proxy.port, timeoutMs);
  socket.setTimeout(timeoutMs, () => socket.destroy(new Error('SOCKS5 socket timeout')));
  try {
    const reader = makeReader(socket);

    // --- greeting ---
    const methods = proxy.username ? [0x00, 0x02] : [0x00];
    socket.write(Buffer.from([0x05, methods.length, ...methods]));
    const greeting = await withTimeout(reader.read(2), timeoutMs, 'SOCKS5 greeting');
    if (greeting[0] !== 0x05) throw new Error('SOCKS5: bad version in greeting reply');
    const method = greeting[1];
    if (method === 0xff) throw new Error('SOCKS5: proxy accepted no auth methods');

    // --- username/password auth (RFC 1929) ---
    if (method === 0x02) {
      if (!proxy.username) throw new Error('SOCKS5: proxy requires username/password auth');
      const u = Buffer.from(proxy.username, 'utf8');
      const p = Buffer.from(proxy.password || '', 'utf8');
      if (u.length > 255 || p.length > 255) throw new Error('SOCKS5: credentials too long');
      socket.write(
        Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p])
      );
      const authReply = await withTimeout(reader.read(2), timeoutMs, 'SOCKS5 auth');
      if (authReply[1] !== 0x00) throw new Error('SOCKS5: authentication failed');
    } else if (method !== 0x00) {
      throw new Error(`SOCKS5: proxy selected unsupported auth method 0x${method.toString(16)}`);
    }

    // --- CONNECT request ---
    const isIp = net.isIP(targetHost) !== 0;
    let addrPart;
    if (isIp && net.isIP(targetHost) === 4) {
      addrPart = Buffer.concat([
        Buffer.from([0x01]),
        Buffer.from(targetHost.split('.').map((x) => Number(x))),
      ]);
    } else if (isIp && net.isIP(targetHost) === 6) {
      // Rare; send as domain to keep the code simple and correct via proxy.
      const name = Buffer.from(targetHost, 'utf8');
      addrPart = Buffer.concat([Buffer.from([0x03, name.length]), name]);
    } else {
      const name = Buffer.from(targetHost, 'utf8');
      if (name.length > 255) throw new Error('SOCKS5: target hostname too long');
      addrPart = Buffer.concat([Buffer.from([0x03, name.length]), name]);
    }
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPart, portBuf]));

    const head = await withTimeout(reader.read(4), timeoutMs, 'SOCKS5 CONNECT reply');
    if (head[0] !== 0x05) throw new Error('SOCKS5: bad version in CONNECT reply');
    if (head[1] !== 0x00) {
      throw new Error(`SOCKS5: CONNECT failed with reply code 0x${head[1].toString(16)}`);
    }
    // Consume bound address per ATYP.
    const atyp = head[3];
    if (atyp === 0x01) await withTimeout(reader.read(4 + 2), timeoutMs, 'SOCKS5 bound addr');
    else if (atyp === 0x04) await withTimeout(reader.read(16 + 2), timeoutMs, 'SOCKS5 bound addr');
    else if (atyp === 0x03) {
      const lenByte = await withTimeout(reader.read(1), timeoutMs, 'SOCKS5 bound addr');
      await withTimeout(reader.read(lenByte[0] + 2), timeoutMs, 'SOCKS5 bound addr');
    } else {
      throw new Error(`SOCKS5: unknown ATYP 0x${atyp.toString(16)} in CONNECT reply`);
    }

    const leftover = reader.detach();
    if (leftover && leftover.length) socket.unshift(leftover);
    socket.setTimeout(0);
    return socket;
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

// ---------------------------------------------------------------------------
// HTTP proxy: CONNECT tunnel
// ---------------------------------------------------------------------------

/**
 * Open a TCP connection to targetHost:targetPort through an HTTP proxy
 * using CONNECT. Resolves to a connected net.Socket (plain; caller wraps
 * with TLS when the target is https).
 */
async function httpConnectTunnel(proxy, targetHost, targetPort, timeoutMs) {
  const socket = await connectTcp(proxy.host, proxy.port, timeoutMs);
  try {
    const headers = [
      `CONNECT ${targetHost}:${targetPort} HTTP/1.1`,
      `Host: ${targetHost}:${targetPort}`,
      `User-Agent: ${BROWSER_UA}`,
      'Proxy-Connection: Keep-Alive',
    ];
    if (proxy.username) {
      const basic = Buffer.from(
        `${proxy.username}:${proxy.password || ''}`,
        'utf8'
      ).toString('base64');
      headers.push(`Proxy-Authorization: Basic ${basic}`);
    }
    socket.write(headers.join('\r\n') + '\r\n\r\n');

    const responseHead = await withTimeout(
      new Promise((resolve, reject) => {
        let buf = Buffer.alloc(0);
        const onData = (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          const idx = buf.indexOf('\r\n\r\n');
          if (idx !== -1) {
            socket.removeListener('data', onData);
            const head = buf.subarray(0, idx).toString('latin1');
            const rest = buf.subarray(idx + 4);
            resolve({ head, rest });
          } else if (buf.length > 65536) {
            socket.removeListener('data', onData);
            reject(new Error('HTTP proxy CONNECT: response head too large'));
          }
        };
        socket.on('data', onData);
        socket.once('error', reject);
        socket.setTimeout(timeoutMs, () =>
          reject(new Error(`HTTP proxy CONNECT timed out after ${timeoutMs}ms`))
        );
      }),
      timeoutMs + 1000,
      'HTTP proxy CONNECT'
    );
    socket.setTimeout(0);
    const statusLine = responseHead.head.split('\r\n')[0] || '';
    const m = statusLine.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
    const status = m ? Number(m[1]) : 0;
    if (status !== 200) {
      socket.destroy();
      throw new Error(`HTTP proxy CONNECT failed with status ${status || 'unknown'}`);
    }
    if (responseHead.rest && responseHead.rest.length) socket.unshift(responseHead.rest);
    return socket;
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 response reader over an arbitrary socket
// ---------------------------------------------------------------------------

function parseResponseHead(headText) {
  const lines = headText.split('\r\n');
  const m = (lines[0] || '').match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})\s*(.*)$/);
  const headers = {};
  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(':');
    if (colon > 0) {
      const k = lines[i].slice(0, colon).trim().toLowerCase();
      const v = lines[i].slice(colon + 1).trim();
      headers[k] = headers[k] ? `${headers[k]}, ${v}` : v;
    }
  }
  return { status: m ? Number(m[1]) : 0, statusText: m ? m[2] || '' : '', headers };
}

function decodeChunked(buf) {
  const out = [];
  let pos = 0;
  while (pos < buf.length) {
    const lineEnd = buf.indexOf('\r\n', pos);
    if (lineEnd === -1) break;
    const sizeStr = buf.subarray(pos, lineEnd).toString('latin1').split(';')[0].trim();
    const size = parseInt(sizeStr, 16);
    if (!Number.isFinite(size) || size < 0) break;
    if (size === 0) break;
    const start = lineEnd + 2;
    out.push(buf.subarray(start, Math.min(start + size, buf.length)));
    pos = start + size + 2;
  }
  return Buffer.concat(out);
}

/**
 * Read a full HTTP response from `socket` until close / content-length /
 * chunked terminator, capping the body at MAX_BODY_BYTES. The request side
 * always sends `Connection: close`, which keeps this simple and robust.
 */
function readHttpResponse(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let raw = Buffer.alloc(0);
    let headDone = false;
    let head = null;
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        reject(new Error(`response read timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);
    if (timer.unref) timer.unref();

    function finish() {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      let bodyBuf = raw.subarray(head.endIdx);
      if (/chunked/i.test(head.headers['transfer-encoding'] || '')) {
        bodyBuf = decodeChunked(bodyBuf);
      } else if (head.headers['content-length']) {
        const len = Number(head.headers['content-length']);
        if (Number.isFinite(len)) bodyBuf = bodyBuf.subarray(0, len);
      }
      resolve({
        status: head.status,
        statusText: head.statusText,
        headers: head.headers,
        body: bodyBuf.subarray(0, MAX_BODY_BYTES).toString('utf8'),
      });
    }
    socket.on('data', (chunk) => {
      raw = Buffer.concat([raw, chunk]);
      if (!headDone) {
        const idx = raw.indexOf('\r\n\r\n');
        if (idx !== -1) {
          headDone = true;
          head = parseResponseHead(raw.subarray(0, idx).toString('latin1'));
          head.endIdx = idx + 4;
          const te = head.headers['transfer-encoding'] || '';
          const cl = Number(head.headers['content-length']);
          // Early-exit conditions once we know the body is complete.
          if (!/chunked/i.test(te) && Number.isFinite(cl) && raw.length - head.endIdx >= cl) {
            finish();
            socket.destroy();
            return;
          }
        }
      } else {
        const te = head.headers['transfer-encoding'] || '';
        const cl = Number(head.headers['content-length']);
        if (!/chunked/i.test(te) && Number.isFinite(cl) && raw.length - head.endIdx >= cl) {
          finish();
          socket.destroy();
          return;
        }
        if (/chunked/i.test(te) && raw.includes('\r\n0\r\n')) {
          // Terminating chunk seen (good enough for marker detection).
          finish();
          socket.destroy();
          return;
        }
      }
      if (raw.length > MAX_BODY_BYTES * 4) {
        finish();
        socket.destroy();
      }
    });
    socket.once('error', (err) => {
      if (!settled) {
        // If we already have a head, a reset after body is tolerable.
        if (headDone) finish();
        else {
          settled = true;
          clearTimeout(timer);
          reject(err);
        }
      }
    });
    socket.once('close', () => {
      if (!settled) {
        if (headDone) finish();
        else {
          settled = true;
          clearTimeout(timer);
          reject(new Error('connection closed before response head'));
        }
      }
    });
  });
}

function buildRequestHead(method, path, hostHeader, extraHeaders) {
  const lines = [
    `${method} ${path} HTTP/1.1`,
    `Host: ${hostHeader}`,
    `User-Agent: ${BROWSER_UA}`,
    'Accept: text/html,application/json,text/plain,*/*',
    'Accept-Language: en-US,en;q=0.9',
    'Connection: close',
  ];
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) lines.push(`${k}: ${v}`);
  }
  return lines.join('\r\n') + '\r\n\r\n';
}

// ---------------------------------------------------------------------------
// fetchThroughProxy: one request (no redirect following)
// ---------------------------------------------------------------------------

/**
 * Fetch `targetUrl` through the parsed proxy, once.
 * Returns { status, headers, body, url }.
 */
async function fetchOnce(proxy, targetUrl, timeoutMs, extraHeaders) {
  const t = new URL(targetUrl);
  const isHttps = t.protocol === 'https:';
  const targetPort = t.port ? Number(t.port) : isHttps ? 443 : 80;
  const targetHost = t.hostname;
  const path = (t.pathname || '/') + (t.search || '');
  const hostHeader = t.port ? `${targetHost}:${t.port}` : targetHost;

  let socket;
  if (proxy.scheme === 'socks5') {
    socket = await socks5Connect(proxy, targetHost, targetPort, timeoutMs);
    if (isHttps) {
      socket = await upgradeToTls(socket, targetHost, timeoutMs);
    }
    socket.write(buildRequestHead('GET', path, hostHeader, extraHeaders));
  } else if (proxy.scheme === 'http') {
    if (isHttps) {
      socket = await httpConnectTunnel(proxy, targetHost, targetPort, timeoutMs);
      socket = await upgradeToTls(socket, targetHost, timeoutMs);
      socket.write(buildRequestHead('GET', path, hostHeader, extraHeaders));
    } else {
      // Plain-http target via HTTP proxy: absolute-URI form, direct to proxy.
      socket = await connectTcp(proxy.host, proxy.port, timeoutMs);
      const headers = {
        ...(extraHeaders || {}),
      };
      const headLines = [
        `GET ${t.toString()} HTTP/1.1`,
        `Host: ${hostHeader}`,
        `User-Agent: ${BROWSER_UA}`,
        'Accept: text/html,application/json,text/plain,*/*',
        'Accept-Language: en-US,en;q=0.9',
        'Connection: close',
        'Proxy-Connection: close',
      ];
      if (proxy.username) {
        const basic = Buffer.from(
          `${proxy.username}:${proxy.password || ''}`,
          'utf8'
        ).toString('base64');
        headLines.push(`Proxy-Authorization: Basic ${basic}`);
      }
      for (const [k, v] of Object.entries(headers)) headLines.push(`${k}: ${v}`);
      socket.write(headLines.join('\r\n') + '\r\n\r\n');
    }
  } else {
    throw new Error(`unsupported proxy scheme ${proxy.scheme}`);
  }

  try {
    return await readHttpResponse(socket, timeoutMs);
  } finally {
    socket.destroy();
  }
}

function upgradeToTls(socket, servername, timeoutMs) {
  return new Promise((resolve, reject) => {
    const tlsSocket = tls.connect({ socket, servername, ALPNProtocols: ['http/1.1'] });
    const timer = setTimeout(() => {
      tlsSocket.destroy();
      reject(new Error(`TLS handshake to ${servername} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    if (timer.unref) timer.unref();
    tlsSocket.once('secureConnect', () => {
      clearTimeout(timer);
      resolve(tlsSocket);
    });
    tlsSocket.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

/** Fetch with redirect following (<= MAX_REDIRECTS), GET only. */
async function fetchWithRedirects(proxy, targetUrl, timeoutMs, extraHeaders) {
  let current = targetUrl;
  let redirects = 0;
  for (;;) {
    const res = await fetchOnce(proxy, current, timeoutMs, extraHeaders);
    const location = res.headers && res.headers.location;
    if (
      [301, 302, 303, 307, 308].includes(res.status) &&
      location &&
      redirects < MAX_REDIRECTS
    ) {
      let next;
      try {
        next = new URL(location, current).toString();
      } catch (_) {
        return { ...res, finalUrl: current, redirects };
      }
      // Google captcha wall is often a redirect to /sorry/ — surface it.
      if (/\/sorry\//.test(next) || /recaptcha/i.test(next)) {
        return { ...res, finalUrl: next, redirects: redirects + 1, captchaRedirect: true };
      }
      current = next;
      redirects++;
      continue;
    }
    return { ...res, finalUrl: current, redirects };
  }
}

// ---------------------------------------------------------------------------
// Pure helpers: IP extraction, DoH TXT parsing, platform classification
// ---------------------------------------------------------------------------

const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6_RE = /\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b/;

function extractIp(text) {
  if (!text) return null;
  const s = String(text).trim();
  // JSON echo shape: {"ip":"1.2.3.4"}
  try {
    const j = JSON.parse(s);
    if (j && typeof j.ip === 'string' && net.isIP(j.ip)) return j.ip;
    if (j && typeof j.origin === 'string') {
      const m = j.origin.match(IPV4_RE) || j.origin.match(IPV6_RE);
      if (m) return m[0];
    }
  } catch (_) {
    /* plain text */
  }
  const m4 = s.match(IPV4_RE);
  if (m4 && net.isIP(m4[0])) return m4[0];
  const m6 = s.match(IPV6_RE);
  if (m6 && net.isIP(m6[0])) return m6[0];
  return null;
}

/**
 * Parse a dns.google DoH JSON response for the o-o.myaddr.l.google.com TXT
 * query. Pure function (unit-tested).
 *
 * The TXT data for myaddr looks like (each string may be quoted):
 *   "203.0.113.9"                       -> resolver egress IP
 *   "172.217.0.0/24" or an ECS string   -> EDNS Client Subnet (optional)
 * dns.google returns Answer[].data as a single string with the character
 * strings space-separated and individually quoted, e.g.
 *   "\"203.0.113.9\" \"172.217.32.0/24\""
 * Returns { resolverIp, ecs } with nulls when absent.
 */
function parseDnsGoogleTxt(jsonText) {
  const result = { resolverIp: null, ecs: null };
  let data;
  try {
    data = typeof jsonText === 'string' ? JSON.parse(jsonText) : jsonText;
  } catch (_) {
    return result;
  }
  if (!data || !Array.isArray(data.Answer)) return result;
  const strings = [];
  for (const ans of data.Answer) {
    if (!ans || typeof ans.data !== 'string') continue;
    // Split quoted character-strings: "a" "b" -> [a, b]; unquoted -> whole.
    const quoted = ans.data.match(/"([^"]*)"/g);
    if (quoted) {
      for (const q of quoted) strings.push(q.slice(1, -1));
    } else if (ans.data.trim()) {
      strings.push(ans.data.trim());
    }
  }
  for (const s of strings) {
    if (!result.resolverIp && net.isIP(s)) {
      result.resolverIp = s;
    } else if (!result.ecs && (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(s) || /ecs/i.test(s))) {
      result.ecs = s;
    }
  }
  return result;
}

/**
 * Classify one platform fetch into a conservative verdict.
 * Pure function. `res` is null on transport error (error in `errorText`).
 * Returns { platform, reachable, httpStatus, signal, verdict, note }.
 */
function classifyPlatform(platform, res, errorText) {
  const base = { platform, reachable: false, httpStatus: null, signal: '', verdict: 'inconclusive', note: '' };
  if (!res) {
    return {
      ...base,
      verdict: 'unreachable',
      signal: 'transport-error',
      note: `request through proxy failed: ${errorText || 'unknown error'}`,
    };
  }
  const body = (res.body || '').toLowerCase();
  const finalUrl = res.finalUrl || '';
  base.httpStatus = res.status;

  // Captcha signals first (Google /sorry/ redirect or recaptcha markers).
  if (
    res.captchaRedirect ||
    /\/sorry\//.test(finalUrl) ||
    body.includes('recaptcha') ||
    body.includes('unusual traffic from your computer network') ||
    body.includes('our systems have detected unusual traffic')
  ) {
    return {
      ...base,
      reachable: true,
      signal: 'captcha',
      verdict: 'captcha-challenged',
      note: 'Google served a captcha / "unusual traffic" challenge to this exit.',
    };
  }

  // Explicit region-block evidence only.
  const markerHit = REGION_BLOCK_MARKERS.find((mk) => body.includes(mk));
  const regionRedirect =
    /unsupported|not-available|region|geo/i.test(finalUrl) && res.redirects > 0;
  if (markerHit || regionRedirect) {
    return {
      ...base,
      reachable: true,
      signal: 'region-block',
      verdict: 'region-blocked',
      note: markerHit
        ? `page contains explicit region marker: "${markerHit}"`
        : `redirected to a region/unsupported page: ${finalUrl}`,
    };
  }

  if (res.status >= 200 && res.status < 300) {
    return { ...base, reachable: true, signal: 'ok', verdict: 'ok', note: `HTTP ${res.status} through proxy.` };
  }
  if (res.status === 401 || res.status === 403) {
    // CRITICAL: a 403 to a scripted request is NOT proof of blocking.
    return {
      ...base,
      reachable: true,
      signal: 'http-403',
      verdict: 'inconclusive',
      note:
        `HTTP ${res.status} to a scripted request — this is NOT proof of blocking; ` +
        'datacenter/script fingerprinting commonly produces 403s. No explicit region-block page was seen.',
    };
  }
  if (res.status === 404) {
    return {
      ...base,
      reachable: true,
      signal: 'http-404',
      verdict: 'inconclusive',
      note: 'HTTP 404 — host answered through the proxy but the path was not found.',
    };
  }
  if (res.status >= 300 && res.status < 400) {
    return {
      ...base,
      reachable: true,
      signal: 'redirect-unfollowed',
      verdict: 'inconclusive',
      note: `HTTP ${res.status} redirect chain ended at ${finalUrl} (redirect budget exhausted or unparseable).`,
    };
  }
  if (res.status >= 500) {
    return {
      ...base,
      reachable: true,
      signal: 'http-5xx',
      verdict: 'inconclusive',
      note: `HTTP ${res.status} from the platform — server-side error, not evidence about the exit IP.`,
    };
  }
  return { ...base, reachable: res.status > 0, signal: `http-${res.status}`, note: `HTTP ${res.status}.` };
}

// ---------------------------------------------------------------------------
// probe()
// ---------------------------------------------------------------------------

/**
 * Probe a proxy end-to-end.
 *
 * @param {string} proxyUrl  http:// or socks5:// proxy URL (auth allowed).
 * @param {object} [opts]
 * @param {number} [opts.requestTimeoutMs=8000]   per-request timeout.
 * @param {number} [opts.totalTimeoutMs=40000]    whole-probe budget.
 * @param {string[]} [opts.echoEndpoints]         override exit-IP endpoints (tests).
 * @param {string|null} [opts.dohUrl]             override DoH URL; null skips DNS check.
 * @param {Array<{platform:string,url:string}>} [opts.platforms] override platform list (tests).
 * @returns {Promise<{ok:boolean, proxy:{scheme,host,port}, exitIps:string[],
 *   exitConsistent:boolean, dns:{resolverIp,ecs,signal},
 *   platforms:Array, errors:string[], elapsedMs:number}>}
 * Never throws for proxy/transport problems — failures land in `errors`
 * (credential-scrubbed). Throws only for programmer error (bad argument types).
 */
async function probe(proxyUrl, opts = {}) {
  const started = Date.now();
  const requestTimeoutMs = opts.requestTimeoutMs || DEFAULT_REQUEST_TIMEOUT_MS;
  const totalTimeoutMs = opts.totalTimeoutMs || DEFAULT_TOTAL_TIMEOUT_MS;
  const echoEndpoints = opts.echoEndpoints || DEFAULT_ECHO_ENDPOINTS;
  const dohUrl = opts.dohUrl === undefined ? DEFAULT_DOH_URL : opts.dohUrl;
  const platformList = opts.platforms || DEFAULT_PLATFORMS;

  const errors = [];
  const result = {
    ok: false,
    proxy: null,
    exitIps: [],
    exitConsistent: false,
    dns: { resolverIp: null, ecs: null, signal: 'not-checked' },
    platforms: [],
    errors,
    elapsedMs: 0,
  };

  let proxy;
  try {
    proxy = parseProxyUrl(proxyUrl);
  } catch (err) {
    // parseProxyUrl messages are already credential-free by construction.
    errors.push(err.message);
    result.elapsedMs = Date.now() - started;
    return result;
  }
  result.proxy = { scheme: proxy.scheme, host: proxy.host, port: proxy.port };
  const label = scrubProxyLabel(proxy);
  const overBudget = () => Date.now() - started > totalTimeoutMs;

  // --- 1. Exit IP echo (>= 2 endpoints) ---
  const seenIps = [];
  for (const endpoint of echoEndpoints) {
    if (overBudget()) {
      errors.push(`probe: total time budget exhausted before echo ${endpoint}`);
      break;
    }
    try {
      const res = await fetchWithRedirects(proxy, endpoint, requestTimeoutMs);
      const ip = res.status >= 200 && res.status < 300 ? extractIp(res.body) : null;
      if (ip) {
        if (!seenIps.includes(ip)) seenIps.push(ip);
      } else {
        errors.push(
          scrubText(`echo ${endpoint} via ${label}: HTTP ${res.status}, no IP parsed`, proxy)
        );
      }
    } catch (err) {
      errors.push(scrubText(`echo ${endpoint} via ${label}: ${safeError(err, proxy)}`, proxy));
    }
  }
  result.exitIps = seenIps;
  result.exitConsistent = seenIps.length === 1;
  if (seenIps.length > 1) {
    errors.push(
      `echo endpoints disagree on exit IP (${seenIps.join(', ')}) — rotating/chained proxy pool is likely`
    );
  }

  // --- 2. DNS-leak signal via dns.google DoH through the proxy ---
  if (dohUrl && !overBudget()) {
    try {
      const res = await fetchWithRedirects(proxy, dohUrl, requestTimeoutMs, {
        Accept: 'application/dns-json',
      });
      if (res.status >= 200 && res.status < 300) {
        const parsed = parseDnsGoogleTxt(res.body);
        result.dns.resolverIp = parsed.resolverIp;
        result.dns.ecs = parsed.ecs;
        if (!parsed.resolverIp) {
          result.dns.signal = 'no-resolver-ip-in-txt-answer';
        } else if (result.exitIps.length && parsed.resolverIp === result.exitIps[0]) {
          result.dns.signal =
            'resolver egress equals exit IP — DNS appears to exit with the proxy traffic (hint only)';
        } else if (result.exitIps.length) {
          result.dns.signal =
            'resolver egress differs from exit IP — HINT only: could be a DNS leak, but anycast ' +
            'resolvers / ECS / provider-side forwarding also explain this; raw facts reported, not a verdict';
        } else {
          result.dns.signal = 'resolver egress captured; no exit IP available to compare (hint only)';
        }
      } else {
        result.dns.signal = `doh-http-${res.status}`;
        errors.push(scrubText(`dns DoH via ${label}: HTTP ${res.status}`, proxy));
      }
    } catch (err) {
      result.dns.signal = 'doh-request-failed';
      errors.push(scrubText(`dns DoH via ${label}: ${safeError(err, proxy)}`, proxy));
    }
  } else if (dohUrl) {
    result.dns.signal = 'skipped-total-time-budget';
  }

  // --- 3. Platform reachability ---
  for (const p of platformList) {
    if (overBudget()) {
      result.platforms.push({
        platform: p.platform,
        reachable: false,
        httpStatus: null,
        signal: 'skipped-total-time-budget',
        verdict: 'inconclusive',
        note: 'whole-probe time budget exhausted before this platform was checked',
      });
      continue;
    }
    try {
      const res = await fetchWithRedirects(proxy, p.url, requestTimeoutMs);
      result.platforms.push(classifyPlatform(p.platform, res, null));
    } catch (err) {
      result.platforms.push(
        classifyPlatform(p.platform, null, scrubText(safeError(err, proxy), proxy))
      );
    }
  }

  result.ok = result.exitIps.length > 0;
  result.elapsedMs = Date.now() - started;
  return result;
}

// ---------------------------------------------------------------------------
// Serverless handler (Vercel-style: async (req, res))
// ---------------------------------------------------------------------------

const MAX_REQUEST_BODY_BYTES = 4096;
const COOLDOWN_MS = 20 * 1000;
const MAX_CONCURRENT_PROBES = 3;
const HANDLER_TOTAL_TIMEOUT_MS = 25000;
const HANDLER_REQUEST_TIMEOUT_MS = 6000;

// In-memory, module-scope rate-limit state (per serverless instance).
const lastProbeAtByKey = new Map();
let runningProbes = 0;

// Test-only hook: lets the endpoint test suite point the engine at
// localhost mock targets (echo/DoH/platform URLs). It is NOT reachable
// from the HTTP request — request input can never influence targets.
let probeOptionOverrides = null;
function setProbeOptionsForTests(overrides) {
  probeOptionOverrides = overrides || null;
}

function sendJson(res, status, obj) {
  res.statusCode = status;
  if (typeof res.setHeader === 'function') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
  }
  res.end(JSON.stringify(obj));
}

function sourceKey(req) {
  const headers = req.headers || {};
  let xff = headers['x-forwarded-for'];
  if (Array.isArray(xff)) xff = xff[0];
  if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

async function readBodyWithCap(req, cap) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > cap) {
      const err = new Error('payload too large');
      err.code = 'PAYLOAD_TOO_LARGE';
      throw err;
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * POST { proxy: "http://user:pass@host:port" } ->
 * 200 { ok, exitIp, exitIps, exitConsistent, dns, platforms{...},
 *       consistency, elapsedMs, errors, proxy:{scheme,host,port} }
 * Protocol/validation/rate errors are 4xx JSON { ok:false, error }.
 * A failed PROBE (unreachable proxy etc.) is still 200 with ok:false.
 */
async function handler(req, res) {
  if (!req || req.method !== 'POST') {
    if (res && typeof res.setHeader === 'function') res.setHeader('Allow', 'POST');
    return sendJson(res, 405, { ok: false, error: 'method not allowed' });
  }

  let rawBody;
  try {
    rawBody = await readBodyWithCap(req, MAX_REQUEST_BODY_BYTES);
  } catch (err) {
    if (err && err.code === 'PAYLOAD_TOO_LARGE') {
      return sendJson(res, 413, { ok: false, error: 'payload too large' });
    }
    return sendJson(res, 400, { ok: false, error: 'could not read request body' });
  }

  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch (_) {
    return sendJson(res, 400, { ok: false, error: 'request body must be valid JSON' });
  }
  if (!payload || typeof payload.proxy !== 'string' || payload.proxy.length === 0) {
    return sendJson(res, 400, { ok: false, error: 'missing required field: proxy' });
  }
  const proxyUrl = payload.proxy;

  // Validate WITHOUT ever echoing the submitted URL (it may carry a
  // password). Scheme must be exactly http or socks5 — note the engine's
  // parseProxyUrl would accept/normalize socks5h, so enforce it here.
  let urlParts;
  try {
    urlParts = new URL(proxyUrl);
  } catch (_) {
    return sendJson(res, 400, { ok: false, error: 'invalid proxy URL' });
  }
  const scheme = urlParts.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'socks5') {
    return sendJson(res, 400, {
      ok: false,
      error: 'unsupported proxy scheme (use http:// or socks5://)',
    });
  }
  if (!urlParts.hostname || !urlParts.port) {
    return sendJson(res, 400, {
      ok: false,
      error: 'proxy URL must include a host and a port',
    });
  }
  let parsed;
  try {
    parsed = parseProxyUrl(proxyUrl);
  } catch (_) {
    return sendJson(res, 400, { ok: false, error: 'invalid proxy URL' });
  }
  const publicProxy = { scheme: parsed.scheme, host: parsed.host, port: parsed.port };

  // --- rate limiting (per instance) ---
  const key = sourceKey(req);
  const now = Date.now();
  for (const [k, t] of lastProbeAtByKey) {
    if (now - t >= COOLDOWN_MS) lastProbeAtByKey.delete(k); // lazy prune
  }
  const last = lastProbeAtByKey.get(key);
  if (last !== undefined && now - last < COOLDOWN_MS) {
    return sendJson(res, 429, {
      ok: false,
      error: 'cooldown',
      retryAfterSec: Math.ceil((COOLDOWN_MS - (now - last)) / 1000),
    });
  }
  if (runningProbes >= MAX_CONCURRENT_PROBES) {
    return sendJson(res, 429, { ok: false, error: 'busy', retryAfterSec: 5 });
  }

  lastProbeAtByKey.set(key, now);
  runningProbes++;
  try {
    const opts = Object.assign({}, probeOptionOverrides || {}, {
      totalTimeoutMs: HANDLER_TOTAL_TIMEOUT_MS,
      requestTimeoutMs: HANDLER_REQUEST_TIMEOUT_MS,
    });
    const r = await probe(proxyUrl, opts);
    const platforms = {};
    for (const p of r.platforms || []) {
      platforms[p.platform] = {
        verdict: p.verdict,
        httpStatus: p.httpStatus,
        signal: p.signal,
        note: p.note,
      };
    }
    return sendJson(res, 200, {
      ok: r.ok,
      exitIp: r.exitIps[0] || null,
      exitIps: r.exitIps,
      exitConsistent: r.exitConsistent,
      dns: { resolverIp: r.dns.resolverIp, ecs: r.dns.ecs, signal: r.dns.signal },
      platforms,
      consistency:
        r.exitIps.length === 0 ? 'no-exit' : r.exitConsistent ? 'single-exit' : 'multi-exit',
      elapsedMs: r.elapsedMs,
      errors: r.errors,
      proxy: r.proxy || publicProxy,
    });
  } catch (err) {
    // probe() does not throw for transport problems; this is a last-resort
    // guard. Still 200, still credential-scrubbed.
    return sendJson(res, 200, {
      ok: false,
      exitIp: null,
      exitIps: [],
      exitConsistent: false,
      dns: { resolverIp: null, ecs: null, signal: 'probe-error' },
      platforms: {},
      consistency: 'no-exit',
      elapsedMs: 0,
      errors: [scrubText(safeError(err, parsed), parsed)],
      proxy: publicProxy,
    });
  } finally {
    runningProbes--;
  }
}

module.exports = handler;
// Engine access for tests (not part of the HTTP surface).
module.exports.probe = probe;
module.exports._parseDnsGoogleTxt = parseDnsGoogleTxt;
module.exports._classifyPlatform = classifyPlatform;
module.exports._extractIp = extractIp;
module.exports._parseProxyUrl = parseProxyUrl;
module.exports._setProbeOptionsForTests = setProbeOptionsForTests;
