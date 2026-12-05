/**
 * GET /api/ip?ip=<IPv4|IPv6>
 *
 * 重做后的数据层：只保留可以核对来源的检测项。
 *  - proxycheck.io  代理 / VPN / Tor 标记与风险分（免费层无需 key，可选 PROXYCHECK_KEY 提高额度）
 *  - ip-api.com     机房 / 代理 / 移动标记（免费层仅 HTTP，服务端调用不受混合内容限制）
 *  - RDAP           注册事实（RIR 官方）
 *  - RIPEstat       BGP 宣告前缀与 ASN
 *  - PeeringDB      运营方自报的网络类型
 *  - DoH            rDNS 反解
 *  - ipwho.is       地理 / ISP / ASN / 时区
 *
 * 不再做的事：
 *  - 不合成「纯净度总分」（各来源口径不同，合成后不可复算）
 *  - 不做「五层对质」四档结论
 *  - 不查询 DNSBL 黑名单（Spamhaus 等禁止经公共解析器查询，且用途与通用封禁不同）
 */

const UA = 'ondvv-ipcheck/2.0 (+https://ondvv.com)';

function isIPv4(s) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(p => {
    const n = Number(p);
    return n >= 0 && n <= 255 && String(n) === p.replace(/^0+(?=\d)/, '');
  });
}
function isIPv6(s) {
  return /^[0-9a-fA-F:]+$/.test(s) && s.includes(':') && s.split(':').length <= 9;
}
function isPrivate(s) {
  if (isIPv4(s)) {
    const p = s.split('.').map(Number);
    if (p[0] === 10 || p[0] === 127 || p[0] === 0) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    if (p[0] >= 224) return true;
    return false;
  }
  const l = s.toLowerCase();
  return l === '::1' || l === '::' || /^f[cd]/.test(l) || /^fe80/.test(l);
}
function ptrName(ip) {
  if (isIPv4(ip)) return ip.split('.').reverse().join('.') + '.in-addr.arpa';
  const parts = ip.split('::');
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts[1] ? parts[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  const full = head.concat(Array(Math.max(0, fill)).fill('0'), tail);
  return full.map(h => { h = h || '0'; while (h.length < 4) h = '0' + h; return h; })
             .join('').split('').reverse().join('.') + '.ip6.arpa';
}

async function getJSON(url, ms = 9000, headers = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'user-agent': UA, ...headers } });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } finally { clearTimeout(t); }
}

async function proxycheck(ip) {
  const key = process.env.PROXYCHECK_KEY ? `&key=${encodeURIComponent(process.env.PROXYCHECK_KEY)}` : '';
  const d = await getJSON(`https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=1&asn=1&risk=1${key}`, 9000);
  if (!d || d.status !== 'ok') throw new Error(d && d.message ? d.message : 'status ' + (d && d.status));
  const rec = d[ip];
  if (!rec) throw new Error('no record');
  return rec;
}
async function ipapi(ip) {
  const f = 'status,message,country,countryCode,region,regionName,city,timezone,isp,org,as,asname,mobile,proxy,hosting,query';
  const d = await getJSON(`http://ip-api.com/json/${ip}?fields=${f}`, 12000);
  if (!d || d.status !== 'success') throw new Error(d && d.message ? d.message : 'status ' + (d && d.status));
  return d;
}
async function rdap(ip) {
  return getJSON('https://rdap.org/ip/' + ip, 12000);
}
async function ripeNet(ip) {
  const d = await getJSON('https://stat.ripe.net/data/network-info/data.json?resource=' + encodeURIComponent(ip), 9000);
  return d && d.data;
}
async function peeringdb(asn) {
  const d = await getJSON('https://www.peeringdb.com/api/net?asn=' + asn, 9000);
  return d && d.data && d.data[0] ? d.data[0] : null;
}
async function ipwhois(ip) {
  return getJSON('https://ipwho.is/' + encodeURIComponent(ip) +
    '?fields=ip,type,success,country,country_code,region,city,timezone,connection', 9000);
}
async function ptr(ip) {
  const name = ptrName(ip);
  const eps = [
    'https://dns.google/resolve?name=' + encodeURIComponent(name) + '&type=PTR',
    'https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(name) + '&type=PTR'
  ];
  for (const u of eps) {
    try {
      const d = await getJSON(u, 6000, { accept: 'application/dns-json' });
      const a = d && d.Answer;
      if (a && a.length) return String(a[0].data).replace(/\.$/, '');
      return '';
    } catch (_) { /* 试下一个 */ }
  }
  return null;
}

module.exports = async function handler(req, res) {
  const ip = String((req.query && req.query.ip) || '').trim().replace(/^\[|\]$/, '');
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'public, max-age=60, stale-while-revalidate=300');

  if (!ip || (!isIPv4(ip) && !isIPv6(ip))) {
    res.statusCode = 400;
    return res.end(JSON.stringify({ error: 'invalid_ip', message: '请提供合法的 IPv4 或 IPv6 地址' }));
  }
  if (isPrivate(ip)) {
    res.statusCode = 400;
    return res.end(JSON.stringify({ error: 'private_ip', message: '私有 / 保留地址不在公网上，没有可查信息' }));
  }

  const out = {
    ip,
    queriedAt: new Date().toISOString(),
    degraded: false,
    factors: [],
    sources: [],
    blacklist: null,
    geo: {},
    basic: { ip },
    notes: []
  };
  const errors = [];
  const src = (id, name, group, ok, extra) => {
    out.sources.push(Object.assign({ id, name, group, ok }, extra || {}));
    if (!ok) out.degraded = true;
  };

  const [pc, ia, rd, rp, wh, pt] = await Promise.all([
    proxycheck(ip).then(v => v).catch(e => { errors.push('proxycheck: ' + e.message); return null; }),
    ipapi(ip).then(v => v).catch(e => { errors.push('ip-api: ' + e.message); return null; }),
    rdap(ip).then(v => v).catch(e => { errors.push('rdap: ' + e.message); return null; }),
    ripeNet(ip).then(v => v).catch(e => { errors.push('ripestat: ' + e.message); return null; }),
    ipwhois(ip).then(v => v).catch(e => { errors.push('ipwho.is: ' + e.message); return null; }),
    ptr(ip).catch(e => { errors.push('ptr: ' + e.message); return null; })
  ]);

  const asn = rp && rp.asns && rp.asns[0] ? String(rp.asns[0]).replace(/^AS/i, '') : null;
  const pdb = asn ? await peeringdb(asn).catch(e => { errors.push('peeringdb: ' + e.message); return null; }) : null;

  /* ---------- proxycheck ---------- */
  if (pc) {
    const t = String(pc.type || '');
    out.sources.push({
      id: 'proxycheck', name: 'proxycheck.io', group: 'risk', ok: true,
      score: typeof pc.risk === 'number' ? pc.risk : null,
      say: `风险分 ${pc.risk}；类型「${t || '未知'}」；proxy=${pc.proxy}` + (pc.provider ? `；运营方 ${pc.provider}` : '')
    });
    if (String(pc.proxy).toLowerCase() === 'yes') {
      out.factors.push({ label: '代理', value: '是', hit: true, bad: true, sources: ['proxycheck'] });
    }
    if (/vpn/i.test(t)) out.factors.push({ label: 'VPN / 匿名服务', value: '是', hit: true, bad: true, sources: ['proxycheck'] });
    if (/tor/i.test(t)) out.factors.push({ label: 'Tor 出口', value: '是', hit: true, bad: true, sources: ['proxycheck'] });
    if (/residential/i.test(t)) out.factors.push({ label: '住宅代理', value: '是', hit: true, bad: true, sources: ['proxycheck'] });
    if (/public proxy|socks|compromised/i.test(t)) {
      out.factors.push({ label: '公共代理', value: '是', hit: true, bad: true, sources: ['proxycheck'] });
    }
    out.factors.push({ label: '网络类型', value: t || '未知', hit: null, bad: false, sources: ['proxycheck'] });
    out.geo.country = out.geo.country || pc.isocode;
    out.geo.region = out.geo.region || pc.region;
    out.geo.city = out.geo.city || pc.city;
    out.geo.timezone = out.geo.timezone || pc.timezone;
    out.geo.org = out.geo.org || pc.provider;
    out.geo.asn = out.geo.asn || pc.asn;
    out.geo.prefix = out.geo.prefix || pc.range;
  } else {
    src('proxycheck', 'proxycheck.io', 'risk', false, { say: '未取得数据' });
  }

  /* ---------- ip-api ---------- */
  if (ia) {
    const tags = [];
    if (ia.hosting) tags.push('机房托管');
    if (ia.proxy) tags.push('代理');
    if (ia.mobile) tags.push('移动网络');
    out.sources.push({
      id: 'ipapi', name: 'ip-api', group: 'type', ok: true, score: null,
      say: tags.length ? '标记为' + tags.join('、') : '未标记机房 / 代理 / 移动'
    });
    if (ia.hosting) out.factors.push({ label: '服务器 / 机房托管', value: '是', hit: true, bad: true, sources: ['ip-api'] });
    if (ia.proxy) out.factors.push({ label: '代理', value: '是', hit: true, bad: true, sources: ['ip-api'] });
    if (ia.mobile) out.factors.push({ label: '移动网络', value: '是', hit: true, bad: false, sources: ['ip-api'] });
    out.geo.country = out.geo.country || ia.countryCode;
    out.geo.region = out.geo.region || ia.regionName;
    out.geo.city = out.geo.city || ia.city;
    out.geo.timezone = out.geo.timezone || ia.timezone;
    out.geo.org = out.geo.org || ia.isp || ia.org;
    out.geo.asn = out.geo.asn || ia.as;
  } else {
    src('ipapi', 'ip-api', 'type', false, { say: '未取得数据' });
  }
  out.notes.push('ip-api 的 proxy 标记存在已知误报（例如公共 DNS 与大型云出口），只作 C 级参考。');

  /* ---------- RDAP ---------- */
  if (rd) {
    const reg = (rd.events || []).find(e => e.eventAction === 'registration');
    out.sources.push({
      id: 'rdap', name: 'RDAP', group: 'reg', ok: true, score: null,
      say: '注册信息：' + (rd.name || rd.handle || '未知') + (reg ? '，' + String(reg.eventDate).slice(0, 10) + ' 注册' : '')
    });
    out.basic.registered = reg ? reg.eventDate : null;
    out.basic.rdapName = rd.name || null;
    out.basic.rdapHandle = rd.handle || null;
    out.basic.rdapStatus = (rd.status || []).join(', ') || null;
  } else {
    src('rdap', 'RDAP', 'reg', false, { say: '未取得数据' });
  }

  /* ---------- RIPEstat ---------- */
  if (rp) {
    out.sources.push({
      id: 'ripe', name: 'RIPEstat', group: 'reg', ok: true, score: null,
      say: '宣告网段 ' + (rp.prefix || '未知') + '，由 ' + ((rp.asns || []).join(', ') || '未知') + ' 宣告'
    });
    out.basic.prefix = rp.prefix || null;
    out.basic.asn = (rp.asns || []).join(', ') || null;
  } else {
    src('ripe', 'RIPEstat', 'reg', false, { say: '未取得数据' });
  }

  /* ---------- PeeringDB ---------- */
  if (pdb) {
    out.sources.push({
      id: 'pdb', name: 'PeeringDB', group: 'type', ok: true, score: null,
      say: `${pdb.name || '未知'} · 自报类型 ${pdb.info_type || '未知'}`
    });
    out.basic.peeringdbType = pdb.info_type || null;
    out.basic.peeringdbName = pdb.name || null;
  } else {
    src('pdb', 'PeeringDB', 'type', false, { say: asn ? '该 ASN 未登记' : '无 ASN，无法查询' });
  }

  /* ---------- PTR ---------- */
  if (pt !== null) {
    out.sources.push({ id: 'ptr', name: 'rDNS', group: 'reg', ok: true, score: null, say: pt ? '反向域名 ' + pt : '无 PTR 记录' });
    out.basic.rdns = pt || null;
    out.basic.hostname = pt || null;
  } else {
    src('ptr', 'rDNS', 'reg', false, { say: 'DoH 不可达' });
  }

  /* ---------- ipwho.is ---------- */
  if (wh && wh.success !== false) {
    out.sources.push({
      id: 'who', name: 'ipwho.is', group: 'type', ok: true, score: null,
      say: `${wh.country || '未知'} / ${wh.city || '未知'}；ISP ${(wh.connection && wh.connection.isp) || '未知'}`
    });
    out.geo.country = out.geo.country || wh.country_code;
    out.geo.region = out.geo.region || wh.region;
    out.geo.city = out.geo.city || wh.city;
    out.geo.timezone = out.geo.timezone || (wh.timezone && wh.timezone.id);
    out.geo.org = out.geo.org || (wh.connection && (wh.connection.isp || wh.connection.org));
    out.geo.asn = out.geo.asn || (wh.connection && wh.connection.asn ? 'AS' + wh.connection.asn : null);
  } else {
    src('who', 'ipwho.is', 'type', false, { say: '未取得数据' });
  }

  out.errors = errors;
  out.blacklist = null;
  out.notes.push('本页不查询 DNSBL 黑名单：Spamhaus 等列表禁止经公共解析器查询，且邮件投递类黑名单与通用封禁口径不同。请到官方工具自查。');

  res.statusCode = 200;
  return res.end(JSON.stringify(out));
};
