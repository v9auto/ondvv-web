/* ============================================================
   ondvv  /api/ip   —— 零依赖 Node Serverless Function  v3.0
   目标：只取可核实的字段，把「是哪一类网络」与「有没有风险」分开取证，
        并输出归一化证据（evidence/votes/facts/coverage），由前端算分。
   兼容：仍然输出 factors / sources(say) / blacklist / geo / basic，
        只把前端换成旧版也不会坏。
   无密钥来源（默认启用）：proxycheck.io、ip-api、ipapi.is、ipwho.is、ip.sb、
        RDAP（RIR 注册库）、RIPEstat（BGP / ASN / RPKI）、PeeringDB、rDNS(DoH)
   需密钥来源（配置环境变量才启用，未配置自动跳过并在 notes 说明）：
        IPinfo、ipregistry、AbuseIPDB、IPQualityScore、IP2Location.io、Scamalytics、GreyNoise
   IPv4 / IPv6 均支持。
   ============================================================ */

const UA = 'ondvv-ipcheck/3.0 (+https://ondvv.com)';
const V = '3.0';

/* ---------------- 同一 IP · 5 分钟结果缓存 ----------------
   第三方免费源（proxycheck.io / ip-api / ipapi.is …）对短时间内的重复请求会回 429，
   同一个 IP 连查两次就可能少几张票、分数与结论跟着跳。这里把「查干净」的完整响应
   在热实例内存里留 5 分钟，并给 CDN 一个 s-maxage=300 的公共缓存头。
   只有显式 ?ip= 的查询才缓存；不带 ?ip=（按请求方 X-Forwarded-For 自检）一律 no-store。 */
const CACHE_TTL = 5 * 60 * 1000;
const CACHE_MAX = 500;
const CACHE = new Map();
function cacheGet(k) {
  const e = CACHE.get(k);
  if (!e) return null;
  if (Date.now() - e.at > CACHE_TTL) { CACHE.delete(k); return null; }
  return e;
}
function cacheSet(k, body) {
  if (CACHE.size >= CACHE_MAX) {
    const first = CACHE.keys().next().value;
    if (first) CACHE.delete(first);
  }
  CACHE.set(k, { at: Date.now(), body });
}

/* ---------------- 输入校验 ---------------- */
function isIPv4(s) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(p => {
    const n = Number(p);
    return n >= 0 && n <= 255 && String(n) === p.replace(/^0+(?=\d)/, '');
  });
}
function isIPv6(s) {
  if (!/^[0-9a-fA-F:]+$/.test(s) || s.indexOf(':') < 0) return false;
  const head = s.split('::');
  if (head.length > 2) return false;
  const parts = s.split(':');
  if (head.length === 1 && parts.length !== 8) return false;
  return parts.every(p => p === '' || /^[0-9a-fA-F]{1,4}$/.test(p));
}
function isPrivate(s) {
  if (isIPv4(s)) {
    const [a, b] = s.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a >= 224) return true;
    return false;
  }
  const l = s.toLowerCase();
  if (l === '::1' || l === '::') return true;
  if (/^f[cd]/.test(l)) return true;          /* fc00::/7 唯一本地地址 */
  if (/^fe80/.test(l)) return true;           /* 链路本地 */
  return false;
}
function ptrName(ip) {
  if (isIPv4(ip)) return ip.split('.').reverse().join('.') + '.in-addr.arpa';
  const parts = ip.split('::');
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts[1] ? parts[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  const full = head.concat(Array(Math.max(0, fill)).fill('0'), tail);
  return full.map(h => h.padStart(4, '0')).reverse().join('').split('').reverse().join('.') + '.ip6.arpa';
}

/* ---------------- HTTP ---------------- */
async function getJSON(url, ms = 6500, headers = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, {
      signal: ctl.signal,
      headers: Object.assign({ 'user-agent': UA, accept: 'application/json' }, headers)
    });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const txt = await r.text();
    try { return JSON.parse(txt); } catch (e) { throw new Error('返回非 JSON'); }
  } finally { clearTimeout(t); }
}

/* ---------------- 无密钥来源 ---------------- */

/* proxycheck.io：代理 / VPN / Tor 标记 + 类型 + 风险分（0–100）
   注意：type=Residential 只说明「这段地址属于住宅宽带」，不等于「住宅代理」。 */
async function s_proxycheck(ip, key) {
  const d = await getJSON('https://proxycheck.io/v2/' + encodeURIComponent(ip) +
    '?vpn=1&asn=1&risk=1' + (key ? '&key=' + encodeURIComponent(key) : ''), 9000);
  if (!d || d.status !== 'ok') throw new Error('状态 ' + ((d && d.status) || '未知'));
  const r = d[ip] || {};
  const type = String(r.type || '');
  const isProxy = String(r.proxy || '').toLowerCase() === 'yes';
  const risk = (r.risk == null ? null : Number(r.risk));
  const ev = [];
  if (isProxy) ev.push({ k: 'proxy', txt: 'proxy=yes，标记为代理', grade: 'C' });
  if (/vpn/i.test(type)) ev.push({ k: 'vpn', txt: 'type=' + type + '，标记为 VPN', grade: 'C' });
  if (/tor/i.test(type)) ev.push({ k: 'tor', txt: 'type=' + type + '，标记为 Tor 出口', grade: 'C' });
  if (/hosting|datacenter|server/i.test(type)) ev.push({ k: 'hosting', txt: 'type=' + type + '，标记为机房 / 托管', grade: 'C' });
  if (/residential/i.test(type)) ev.push({ k: 'residential', txt: 'type=Residential：该段属于住宅宽带用户线路', grade: 'C' });
  else if (/^isp$/i.test(type)) ev.push({ k: 'residential', txt: 'type=ISP：该段属于 ISP 用户线路', grade: 'C' });
  if (/business|commercial/i.test(type)) ev.push({ k: 'business', txt: 'type=' + type + '，属于企业网段', grade: 'C' });
  if (/mobile|cellular/i.test(type)) ev.push({ k: 'mobile', txt: 'type=' + type + '，属于移动网络', grade: 'C' });
  return {
    id: 'proxycheck', name: 'proxycheck.io', group: 'type', keyless: true,
    say: (isProxy ? 'proxy=yes，标记为代理' : 'proxy=no，未标记代理') +
         '；类型 ' + (type || '未知') + (risk != null ? '；风险分 ' + risk : ''),
    score: risk,
    fields: {
      proxy: isProxy ? 'yes' : 'no', type: type || null, risk,
      provider: r.provider || null, isp: r.isp || null, org: r.organisation || null,
      asn: r.asn || null, range: r.range || null, last_seen: r['last seen'] || null,
      detection_engines: r.detections != null ? r.detections : null
    },
    ev, vote: { v: isProxy },
    risk: { name: 'proxycheck.io', score: risk, say: '风险分 ' + (risk == null ? '—' : risk) + '/100（自有情报 + 众包，口径不公开）' },
    facts: { proxycheckType: type || null }
  };
}

/* ip-api 免费版：代理 / 机房 / 移动布尔标记 + ISP / ASN / 地理（非商业免费，45 次/分钟） */
async function s_ipapi(ip) {
  const f = 'status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query';
  const d = await getJSON('http://ip-api.com/json/' + encodeURIComponent(ip) + '?fields=' + f, 7000);
  if (!d || d.status !== 'success') throw new Error(d && d.message ? d.message : '查询失败');
  const ev = [];
  if (d.proxy) ev.push({ k: 'proxy', txt: 'proxy=true，标记为代理', grade: 'C' });
  if (d.hosting) ev.push({ k: 'hosting', txt: 'hosting=true，标记为机房 / 托管', grade: 'C' });
  if (d.mobile) ev.push({ k: 'mobile', txt: 'mobile=true，属于移动网络', grade: 'C' });
  /* 正面属性：三个布尔都是 false 且拿到了 ISP 名称 → 这是一条 ISP 用户线路
     （不是机房、不是移动网、未被标记代理）。ip-api 是免费源里最稳定的一张票，
     浏览器端 ipregistry 撞 429 时，住宅票数不会因为少一个源就掉一档。 */
  if (!d.proxy && !d.hosting && !d.mobile && d.isp) {
    ev.push({ k: 'residential', txt: 'hosting=false、mobile=false、proxy=false，ISP 为 ' + d.isp + '（ISP 用户线路，非机房 / 移动 / 代理）', grade: 'C' });
  }
  const neg = [];
  if (!d.proxy) neg.push('未标记代理');
  if (!d.hosting) neg.push('未标记机房托管');
  if (!d.mobile) neg.push('不是移动网络');
  return {
    id: 'ipapi', name: 'ip-api', group: 'type', keyless: true,
    say: neg.join('，') + (d.isp ? '；ISP ' + d.isp : '') + (d.as ? '；' + d.as : ''),
    score: null,
    fields: {
      proxy: !!d.proxy, hosting: !!d.hosting, mobile: !!d.mobile,
      isp: d.isp || null, org: d.org || null, as: d.as || null, asname: d.asname || null,
      reverse: d.reverse || null, country: d.country || null, countryCode: d.countryCode || null,
      region: d.regionName || null, city: d.city || null, timezone: d.timezone || null,
      lat: d.lat != null ? d.lat : null, lon: d.lon != null ? d.lon : null
    },
    ev, vote: { v: !!d.proxy },
    geo: {
      country: d.countryCode || null, countryName: d.country || null, region: d.regionName || null,
      city: d.city || null, timezone: d.timezone || null, org: d.isp || d.org || null,
      asn: d.as ? String(d.as).split(' ')[0] : null, lat: d.lat, lon: d.lon
    }
  };
}

/* ipapi.is：机房 / 代理 / VPN / Tor / 滥用 / 移动 / Anycast + ASN 类型 + ASN 滥用分 */
async function s_ipapis(ip, key) {
  const d = await getJSON('https://api.ipapi.is/?q=' + encodeURIComponent(ip) + (key ? '&key=' + encodeURIComponent(key) : ''), 9000);
  if (!d || d.error) throw new Error((d && d.error) || '查询失败');
  const ev = [];
  if (d.is_datacenter) ev.push({ k: 'hosting', txt: 'is_datacenter=true，属于数据中心 / 机房', grade: 'B' });
  if (d.is_proxy) ev.push({ k: 'proxy', txt: 'is_proxy=true，标记为代理', grade: 'B' });
  if (d.is_vpn) ev.push({ k: 'vpn', txt: 'is_vpn=true，标记为 VPN', grade: 'B' });
  if (d.is_tor) ev.push({ k: 'tor', txt: 'is_tor=true，标记为 Tor 出口', grade: 'B' });
  if (d.is_abuser) ev.push({ k: 'proxy', txt: 'is_abuser=true，该地址有滥用记录', grade: 'B' });
  if (d.is_mobile) ev.push({ k: 'mobile', txt: 'is_mobile=true，属于移动网络', grade: 'B' });
  const comp = d.company || {}, asn = d.asn || {}, loc = d.location || {};
  const ct = String(comp.type || '');
  if (ct && !d.is_datacenter && !d.is_proxy && !d.is_vpn && !d.is_tor) {
    if (/isp/i.test(ct)) ev.push({ k: 'residential', txt: 'company.type=isp：运营方是宽带运营商', grade: 'C' });
    else if (/hosting/i.test(ct)) ev.push({ k: 'hosting', txt: 'company.type=' + ct, grade: 'C' });
  }
  /* ASN 类型：与 company.type 同一口径但不互相覆盖，免费额度下常见只回其中一个 */
  const at = String(asn.type || '');
  if (/isp/i.test(at) && !/isp/i.test(ct) && !d.is_datacenter && !d.is_proxy && !d.is_vpn && !d.is_tor) {
    ev.push({ k: 'residential', txt: 'asn.type=isp（ipapi.is）', grade: 'B' });
  }
  const abuserRaw = asn.abuser_score != null ? String(asn.abuser_score) : null;
  const abuserNum = abuserRaw ? Number(String(abuserRaw).split(' ')[0]) : null;
  const riskArr = [];
  if (abuserNum != null && !isNaN(abuserNum)) {
    riskArr.push({
      name: 'ipapi.is ASN 滥用分',
      score: Math.max(0, Math.min(100, Math.round(abuserNum * 100))),
      say: 'ASN 滥用评分 ' + abuserRaw + '（原始 0–1，本页 ×100 后与其它 0–100 风险分并列）'
    });
  }
  return {
    id: 'ipapis', name: 'ipapi.is', group: 'type', keyless: !key,
    say: '机房 ' + (d.is_datacenter ? '是' : '否') + '；代理 ' + (d.is_proxy ? '是' : '否') +
         '；VPN ' + (d.is_vpn ? '是' : '否') + '；Tor ' + (d.is_tor ? '是' : '否') +
         '；移动 ' + (d.is_mobile ? '是' : '否') + (asn.org ? '；AS' + (asn.asn || '') + ' ' + asn.org : ''),
    score: riskArr.length ? riskArr[0].score : null,
    fields: {
      is_datacenter: !!d.is_datacenter, is_proxy: !!d.is_proxy, is_vpn: !!d.is_vpn,
      is_tor: !!d.is_tor, is_abuser: !!d.is_abuser, is_mobile: !!d.is_mobile, is_anycast: !!d.is_anycast,
      asn: asn.asn || null, asn_org: asn.org || null, asn_type: asn.type || null,
      asn_abuser_score: abuserRaw, asn_netname: asn.netname || null,
      company: comp.name || null, company_type: ct || null, company_abuser_score: comp.abuser_score != null ? String(comp.abuser_score) : null,
      country: loc.country || null, country_code: loc.country_code || null, city: loc.city || null,
      timezone: loc.timezone || null, rir: d.rir || null
    },
    ev, vote: { v: !!(d.is_proxy || d.is_vpn || d.is_tor) },
    risks: riskArr,
    facts: { asnType: asn.type || null, usage: null, datacenter: !!d.is_datacenter, anycast: !!d.is_anycast, abuser: !!d.is_abuser },
    geo: {
      country: loc.country_code || null, countryName: loc.country || null, city: loc.city || null,
      timezone: loc.timezone || null, org: asn.org || null, asn: asn.asn ? 'AS' + asn.asn : null
    }
  };
}

/* ipwho.is：地理 / ASN / 运营商交叉（无密钥） */
async function s_ipwho(ip) {
  const d = await getJSON('https://ipwho.is/' + encodeURIComponent(ip), 9000);
  if (!d || d.success === false) throw new Error((d && d.message) || '查询失败');
  const c = d.connection || {};
  return {
    id: 'who', name: 'ipwho.is', group: 'type', keyless: true,
    say: (d.country || '未知') + ' / ' + (d.city || '未知') + '；ISP ' + (c.isp || '未知') +
         (c.asn ? '；AS' + c.asn : '') + (d.timezone && d.timezone.id ? '；时区 ' + d.timezone.id : ''),
    score: null,
    fields: {
      country: d.country || null, country_code: d.country_code || null, region: d.region || null,
      city: d.city || null, isp: c.isp || null, org: c.org || null, asn: c.asn || null,
      domain: c.domain || null, timezone: d.timezone && d.timezone.id ? d.timezone.id : null
    },
    ev: [],
    geo: {
      country: d.country_code || null, countryName: d.country || null, region: d.region || null,
      city: d.city || null, timezone: d.timezone && d.timezone.id ? d.timezone.id : null,
      org: c.isp || c.org || null, asn: c.asn ? 'AS' + c.asn : null
    }
  };
}

/* ip.sb：地理 / ASN 交叉，原生支持 IPv6 */
async function s_ipsb(ip) {
  const d = await getJSON('https://api.ip.sb/geoip/' + encodeURIComponent(ip), 9000);
  if (!d || d.ip == null) throw new Error('查询失败');
  return {
    id: 'ipsb', name: 'ip.sb', group: 'type', keyless: true,
    say: (d.country || '未知') + ' / ' + (d.city || '未知') + '；组织 ' + (d.organization || d.isp || '未知') +
         (d.asn ? '；AS' + d.asn : ''),
    score: null,
    fields: {
      country: d.country || null, country_code: d.country_code || null, region: d.region || null,
      city: d.city || null, isp: d.isp || null, org: d.organization || null, asn: d.asn || null,
      timezone: d.timezone || null
    },
    ev: [],
    geo: {
      country: d.country_code || null, countryName: d.country || null, region: d.region || null,
      city: d.city || null, timezone: d.timezone || null,
      org: d.organization || d.isp || null, asn: d.asn ? 'AS' + d.asn : null
    }
  };
}

/* RDAP 的注册国可能不在顶层 country 上：ARIN / RIPE 的子分配经常只写在
   实体（entities）的 vCard adr / country 字段里。这里只读 RIR 登记数据本身，
   不拿 ISP 名称或地理定位去猜。 */
function vcardCountry(entities) {
  const two = v => {
    const s = String(v == null ? '' : v).trim();
    return /^[A-Za-z]{2}$/.test(s) ? s.toUpperCase() : null;
  };
  function fromAdr(val) {
    if (Array.isArray(val)) {
      for (const p of val) { const c = two(p); if (c) return c; }
      return null;
    }
    if (typeof val === 'string') {
      const parts = val.split(/[,;]/).map(s => s.trim());
      for (const p of parts) { const c = two(p); if (c) return c; }
      const m = /\b([A-Z]{2})\b/.exec(val);
      return m ? m[1] : null;
    }
    return null;
  }
  function scan(list) {
    for (const e of (list || [])) {
      if (!e) continue;
      const v = (e.vcardArray && e.vcardArray[1]) || [];
      for (const x of v) {
        if (!x) continue;
        if (x[0] === 'adr') { const c = fromAdr(x[3]); if (c) return c; }
        if (x[0] === 'country') { const c = two(Array.isArray(x[3]) ? x[3][0] : x[3]); if (c) return c; }
      }
      const sub = scan(e.entities);
      if (sub) return sub;
    }
    return null;
  }
  return scan(entities);
}

/* RDAP：RIR 注册库一手数据（rdap.org 会自动跳转到对应 RIR） */
async function s_rdap(ip) {
  const d = await getJSON('https://rdap.org/ip/' + encodeURIComponent(ip), 7500);
  if (!d || (!d.name && !d.handle && !d.startAddress)) throw new Error('无注册记录');
  let holder = null;
  (d.entities || []).forEach(e => {
    if (holder) return;
    const v = (e.vcardArray && e.vcardArray[1]) || [];
    v.forEach(x => {
      if (x && x[0] === 'fn' && x[3] && !holder) holder = String(x[3]);
    });
  });
  const events = {};
  (d.events || []).forEach(e => { if (e && e.eventAction) events[e.eventAction] = e.eventDate; });
  const vcCountry = vcardCountry(d.entities);
  const country = d.country || vcCountry || null;
  const countrySource = d.country ? 'rdap' : (vcCountry ? 'vcard' : null);
  return {
    id: 'rdap', name: 'RDAP 注册库', group: 'reg', keyless: true,
    say: '地址块 ' + (d.name || d.handle || '—') + (country ? '（' + country + (countrySource === 'vcard' ? '，取自登记实体 vCard' : '') + '）' : '；注册库未登记注册国') +
         (d.startAddress ? '；范围 ' + d.startAddress + ' – ' + (d.endAddress || '') : '') +
         (holder ? '；登记主体 ' + holder : '') + (events.registration ? '；注册于 ' + events.registration : ''),
    score: null,
    fields: {
      name: d.name || null, handle: d.handle || null, type: d.type || null, country,
      countrySource,
      startAddress: d.startAddress || null, endAddress: d.endAddress || null,
      parentHandle: d.parentHandle || null, holder,
      registration: events.registration || null, lastChanged: events.lastChanged || null,
      rir: (d.port43 || '').replace('whois.', '') || null
    },
    ev: [],
    facts: { rdapName: d.name || null, rdapCountry: country, rdapHolder: holder, registered: events.registration || null }
  };
}

/* StopForumSpam：论坛垃圾账号历史（免费 HTTP，无需密钥；只报它自己的记录） */
async function s_sfs(ip) {
  const d = await getJSON('https://api.stopforumspam.org/api?ip=' + encodeURIComponent(ip) + '&json', 7000);
  const r = (d && d.ip) || null;
  if (!r) throw new Error((d && d.success === 0) ? '接口返回失败' : '无记录结构');
  const appears = r.appears === true || r.appears === 1 || r.appears === 'true';
  const frequency = Number(r.frequency || 0) || 0;
  return {
    id: 'sfs', name: 'StopForumSpam', group: 'risk', keyless: true,
    say: appears ? '在垃圾账号记录中，累计 ' + frequency + ' 次' + (r.lastseen ? '，最近 ' + r.lastseen : '') : '不在垃圾账号记录（0 次）',
    score: null,
    fields: { appears, frequency, lastseen: r.lastseen || null },
    ev: [], facts: {}
  };
}

/* AlienVault OTX：社区威胁情报（免费 HTTP；只报真实返回的 pulse 数） */
async function s_otx(ip) {
  const kind = isIPv4(ip) ? 'IPv4' : 'IPv6';
  const d = await getJSON('https://otx.alienvault.com/api/v1/indicators/' + kind + '/' + encodeURIComponent(ip) + '/general', 8000,
    { 'user-agent': 'Mozilla/5.0 (compatible; onvv-ipcheck/3.0; +https://ondvv.com)' });
  if (!d || typeof d !== 'object') throw new Error('返回为空');
  const cnt = d.pulse_info && d.pulse_info.count != null ? Number(d.pulse_info.count) : null;
  if (cnt === null || isNaN(cnt)) throw new Error('返回里没有 pulse_info.count');
  const rep = d.reputation != null ? Number(d.reputation) : null;
  return {
    id: 'otx', name: 'AlienVault OTX', group: 'risk', keyless: true,
    say: cnt > 0 ? '关联 ' + cnt + ' 条威胁情报（pulse）' + (rep != null ? '，reputation=' + rep : '') : '0 条威胁情报（干净）',
    score: null,
    fields: { pulses: cnt, reputation: rep, validated: d.validation ? d.validation.length : null },
    ev: [], facts: {}
  };
}

/* RIPEstat：BGP 宣告 + ASN 概览 + RPKI（RIPE NCC 一手采集） */
async function s_ripenet(ip) {
  const d = await getJSON('https://stat.ripe.net/data/network-info/data.json?resource=' + encodeURIComponent(ip), 9000);
  const data = (d && d.data) || {};
  if (!data.prefix && !(data.asns || []).length) throw new Error('无 BGP 数据');
  return {
    id: 'ripe', name: 'RIPEstat BGP', group: 'reg', keyless: true,
    say: '已宣告前缀 ' + (data.prefix || '—') + '；起源 AS ' + ((data.asns || []).join(', ') || '—'),
    score: null,
    fields: { prefix: data.prefix || null, asns: data.asns || [], source: (d.data && d.data.source) || null },
    ev: [],
    facts: { bgpPrefix: data.prefix || null, bgpAsns: data.asns || [] }
  };
}
async function s_ripeas(asn) {
  if (!asn) throw new Error('无 ASN');
  const d = await getJSON('https://stat.ripe.net/data/as-overview/data.json?resource=AS' + asn, 9000);
  const data = (d && d.data) || {};
  return {
    id: 'ripeas', name: 'RIPEstat AS 概览', group: 'reg', keyless: true,
    say: 'AS' + asn + ' 持有人：' + (data.holder || '未登记') + (data.announced ? '；宣告前缀 ' + String(data.announced) : ''),
    score: null,
    fields: { asn: 'AS' + asn, holder: data.holder || null, announced: data.announced != null ? String(data.announced) : null },
    ev: [],
    facts: { asHolder: data.holder || null }
  };
}
async function s_rpki(asn, prefix) {
  if (!asn || !prefix) throw new Error('无 ASN / 前缀');
  const d = await getJSON('https://stat.ripe.net/data/rpki-validation/data.json?resource=AS' + asn + '&prefix=' + encodeURIComponent(prefix), 9000);
  const data = (d && d.data) || {};
  return {
    id: 'rpki', name: 'RIPEstat RPKI', group: 'reg', keyless: true,
    say: 'RPKI 校验状态：' + (data.status || '未知') + (data.validating_roas ? '；匹配 ROA ' + data.validating_roas.length + ' 条' : ''),
    score: null,
    fields: { status: data.status || null, roas: (data.validating_roas || []).length, description: data.description || null },
    ev: [],
    facts: { rpki: data.status || null }
  };
}

/* PeeringDB：运营方在库里的自报网络类型 */
async function s_pdb(asn) {
  if (!asn) throw new Error('无 ASN');
  const d = await getJSON('https://www.peeringdb.com/api/net?asn=' + asn, 9000);
  const n = d && d.data && d.data[0];
  if (!n) throw new Error('未登记');
  const ev = [];
  const it = String(n.info_type || '');
  /* 只有明确的消费级接入类型才是住宅证据。NSP（骨干 / 转接）、IXP、Route Server、Content、
     Facility 描述的是「运营方属于哪一类网络」，不等于「这条地址是住宅还是企业」——
     把 NSP 当住宅（旧版）会把 AT&T 这类真家宽算成企业/机构，属判定错误。 */
  if (/^isp$/i.test(it) || /cable|dsl/i.test(it)) {
    ev.push({ k: 'residential', txt: 'PeeringDB 自报类型：' + it + '（消费级宽带 / ISP）', grade: 'B' });
  } else if (/content/i.test(it)) {
    ev.push({ k: 'hosting', txt: 'PeeringDB 自报类型：' + it + '（内容 / 托管侧）', grade: 'B' });
  } else if (/enterprise|network services reseller/i.test(it)) {
    ev.push({ k: 'business', txt: 'PeeringDB 自报类型：' + it + '（企业 / 转售网络）', grade: 'B' });
  } else if (it) {
    ev.push({ k: 'info', txt: 'PeeringDB 自报类型：' + it + '（只说明运营方网络类别，不作为住宅 / 企业属性证据）', grade: 'C' });
  }
  return {
    id: 'pdb', name: 'PeeringDB', group: 'type', keyless: true,
    say: '自报类型：' + (n.info_type || '未填') + (n.name ? '；网络名 ' + n.name : '') +
         (n.policy_general ? '；路由策略 ' + n.policy_general : '') +
         (ev.length ? '' : '；该类别只描述运营方，不构成本条地址的属性证据'),
    score: null,
    fields: {
      name: n.name || null, info_type: n.info_type || null, policy_general: n.policy_general || null,
      ratio: n.ratio || null, irr_as_set: n.irr_as_set || null, traffic: n.info_traffic || null,
      looking_glass: n.looking_glass || null, updated: n.updated || null
    },
    ev,
    facts: { pdbType: n.info_type || null },
    pdb: { info_type: n.info_type || null, name: n.name || null }
  };
}

/* rDNS：DoH 查 PTR（Cloudflare 主、Google 备） */
async function s_ptr(ip) {
  const name = ptrName(ip);
  const eps = [
    'https://cloudflare-dns.com/dns-query?name=' + name + '&type=PTR',
    'https://dns.google/resolve?name=' + name + '&type=PTR'
  ];
  let last = null;
  for (const url of eps) {
    try {
      const d = await getJSON(url, 6000, { accept: 'application/dns-json' });
      const ans = (d && d.Answer) || [];
      const rec = ans.filter(a => a && (a.type === 12));
      if (rec.length) return { ptr: String(rec[0].data || '').replace(/\.$/, ''), err: null };
      if (d && d.Status === 0) return { ptr: null, err: null };  /* 明确无 PTR */
      last = new Error('DoH Status ' + ((d && d.Status) || '?'));
    } catch (e) { last = e; }
  }
  throw (last || new Error('DoH 不可达'));
}

/* ---------------- 需密钥来源（未配置则跳过） ---------------- */
/* ipregistry：带密钥时在服务端取（浏览器端 key=tryout 会被 429，服务端带 key 稳定，
   且整份响应进 /api/ip 的 5 分钟缓存，重复查询不浪费额度）。
   安全标记是它的强项：代理 / VPN / Tor / 住宅代理 / 中继 / 云厂商 / 滥用。
   连接类型（isp / business / hosting / education）同一输出，前端 S.ipr 由这里回填。 */
async function s_ipregistry(ip, key) {
  const d = await getJSON('https://api.ipregistry.co/' + encodeURIComponent(ip) +
    '?key=' + encodeURIComponent(key), 9000);
  if (!d || d.error || d.message || d.code) {
    throw new Error((d && (d.message || d.code || d.error)) || '查询失败');
  }
  const sec = d.security || {}, con = d.connection || {}, comp = d.company || {}, loc = d.location || {};
  const ct = String(con.type || '');
  const ev = [];
  if (sec.is_proxy) ev.push({ k: 'proxy', txt: 'is_proxy=true，标记为代理（ipregistry）', grade: 'B' });
  if (sec.is_vpn) ev.push({ k: 'vpn', txt: 'is_vpn=true，标记为 VPN（ipregistry）', grade: 'B' });
  if (sec.is_tor || sec.is_tor_exit) ev.push({ k: 'tor', txt: '标记为 Tor 出口（ipregistry）', grade: 'B' });
  if (sec.is_residential_proxy) ev.push({ k: 'residentialProxy', txt: 'is_residential_proxy=true，标记为住宅代理（ipregistry）', grade: 'B' });
  if (sec.is_cloud_provider) ev.push({ k: 'hosting', txt: 'is_cloud_provider=true，属于云 / 托管（ipregistry）', grade: 'B' });
  if (sec.is_relay) ev.push({ k: 'vpn', txt: 'is_relay=true，标记为匿名中继（ipregistry）', grade: 'B' });
  if (sec.is_abuser || sec.is_attacker || sec.is_threat) {
    ev.push({ k: 'proxy', txt: '情报标记：滥用 / 攻击 / 威胁（ipregistry）', grade: 'B' });
  }
  if (ct === 'hosting') ev.push({ k: 'hosting', txt: 'connection.type=hosting（ipregistry）', grade: 'B' });
  else if (ct === 'isp') ev.push({ k: 'residential', txt: 'connection.type=isp（ipregistry，服务端带密钥）', grade: 'B' });
  else if (ct === 'business' || ct === 'education' || ct === 'government') {
    ev.push({ k: 'business', txt: 'connection.type=' + ct + '（ipregistry）', grade: 'B' });
  }
  const cobj = loc.country;
  const cc = cobj && typeof cobj === 'object' ? (cobj.code || null) : null;
  const cname = cobj && typeof cobj === 'object' ? (cobj.name || null) : (cobj || null);
  const regn = loc.region && typeof loc.region === 'object' ? (loc.region.name || null) : (loc.region || null);
  /* ipregistry 的时区在顶层 time_zone，带 key 时是对象 {id, name, offset}：只取 IANA 字符串 */
  const tzRaw = d.time_zone || loc.time_zone || loc.timezone || null;
  const tz = tzRaw && typeof tzRaw === 'object' ? (tzRaw.id || tzRaw.name || null) : tzRaw;
  return {
    id: 'ipregistry', name: 'ipregistry', group: 'type', keyless: false,
    say: '连接类型 ' + (ct || '未知') + '；公司 ' + (comp.name || con.organization || '未知') +
         (comp.type ? '（' + comp.type + '）' : '') +
         '；代理 ' + (sec.is_proxy ? '是' : '否') + '；VPN ' + (sec.is_vpn ? '是' : '否') +
         '；Tor ' + (sec.is_tor || sec.is_tor_exit ? '是' : '否') +
         (sec.is_cloud_provider ? '；云厂商' : '') + (sec.is_abuser || sec.is_threat || sec.is_attacker ? '；滥用 / 威胁标记' : ''),
    score: null,
    fields: {
      connection_type: ct || null, connection_organization: con.organization || null,
      connection_asn: con.asn || null, connection_domain: con.domain || null,
      company_name: comp.name || null, company_type: comp.type || null,
      is_proxy: !!sec.is_proxy, is_vpn: !!sec.is_vpn, is_tor: !!sec.is_tor, is_tor_exit: !!sec.is_tor_exit,
      is_residential_proxy: !!sec.is_residential_proxy, is_cloud_provider: !!sec.is_cloud_provider,
      is_relay: !!sec.is_relay, is_abuser: !!sec.is_abuser, is_attacker: !!sec.is_attacker, is_threat: !!sec.is_threat,
      country: cname, country_code: cc, region: regn, city: loc.city || null,
      latitude: loc.latitude != null ? loc.latitude : null,
      longitude: loc.longitude != null ? loc.longitude : null,
      timezone: tz
    },
    ev,
    vote: { v: !!(sec.is_proxy || sec.is_vpn || sec.is_tor || sec.is_tor_exit) },
    facts: { ipregistryType: ct || null },
    geo: {
      country: cc, countryName: cname, region: regn, city: loc.city || null,
      timezone: tz,
      org: comp.name || con.organization || null,
      asn: con.asn ? 'AS' + con.asn : null,
      lat: loc.latitude != null ? loc.latitude : null,
      lon: loc.longitude != null ? loc.longitude : null
    }
  };
}
async function s_ipinfo(ip, token) {
  const d = await getJSON('https://ipinfo.io/' + encodeURIComponent(ip) + '/json?token=' + encodeURIComponent(token), 9000);
  const priv = d.privacy || {};
  const ev = [];
  if (priv.vpn) ev.push({ k: 'vpn', txt: 'privacy.is_vpn=true，标记为 VPN', grade: 'B' });
  if (priv.proxy) ev.push({ k: 'proxy', txt: 'privacy.is_proxy=true，标记为代理', grade: 'B' });
  if (priv.tor) ev.push({ k: 'tor', txt: 'privacy.is_tor=true，标记为 Tor 出口', grade: 'B' });
  if (priv.relay) ev.push({ k: 'vpn', txt: 'privacy.is_relay=true，标记为匿名中继', grade: 'B' });
  if (priv.hosting) ev.push({ k: 'hosting', txt: 'privacy.is_hosting=true，属于托管 / 机房', grade: 'B' });
  if (priv.service) ev.push({ k: 'vpn', txt: 'privacy.service=' + priv.service, grade: 'B' });
  const at = d.asn && d.asn.type ? String(d.asn.type) : null;
  if (at === 'isp') ev.push({ k: 'residential', txt: 'asn.type=isp（ipinfo）', grade: 'B' });
  else if (at === 'hosting') ev.push({ k: 'hosting', txt: 'asn.type=hosting（ipinfo）', grade: 'B' });
  else if (at === 'business' || at === 'education' || at === 'government') ev.push({ k: 'business', txt: 'asn.type=' + at + '（ipinfo）', grade: 'B' });
  return {
    id: 'ipinfo', name: 'IPinfo', group: 'type', keyless: false,
    say: 'ASN ' + ((d.org) || '—') + (at ? '；asn.type=' + at : '') +
         (priv.vpn ? '；隐私：VPN' : '') + (priv.proxy ? '；隐私：代理' : '') + (priv.tor ? '；隐私：Tor' : ''),
    score: null,
    fields: {
      org: d.org || null, asn: (d.asn && d.asn.asn) || null, asn_type: at,
      asn_name: (d.asn && d.asn.name) || null, asn_domain: (d.asn && d.asn.domain) || null,
      country: d.country || null, city: d.city || null, timezone: d.timezone || null,
      privacy: priv, hostname: d.hostname || null
    },
    ev,
    facts: { asnType: at, ipinfoType: at }
  };
}
async function s_abuseipdb(ip, key) {
  const d = await getJSON('https://api.abuseipdb.com/api/v2/check?ipAddress=' + encodeURIComponent(ip) + '&maxAgeInDays=365', 9000, {
    key: key, accept: 'application/json'
  });
  const r = (d && d.data) || {};
  const conf = Number(r.abuseConfidenceScore || 0);
  return {
    id: 'abuseipdb', name: 'AbuseIPDB', group: 'risk', keyless: false,
    say: '滥用置信度 ' + conf + '/100；举报 ' + (r.totalReports || 0) + ' 次' +
         (r.lastReportedAt ? '；最近 ' + r.lastReportedAt : '') + (r.usageType ? '；用途 ' + r.usageType : ''),
    score: conf,
    fields: {
      abuseConfidenceScore: conf, totalReports: r.totalReports || 0, lastReportedAt: r.lastReportedAt || null,
      usageType: r.usageType || null, isp: r.isp || null, domain: r.domain || null,
      countryCode: r.countryCode || null, isTor: !!r.isTor, isWhitelisted: r.isWhitelisted
    },
    ev: conf >= 50 ? [{ k: 'proxy', txt: 'AbuseIPDB 滥用置信度 ' + conf + '，有较多举报', grade: 'C' }] : [],
    risk: { name: 'AbuseIPDB', score: conf, say: '滥用置信度 ' + conf + '/100（众包举报）' },
    facts: { abuse: { confidence: conf, reports: r.totalReports || 0, lastReported: r.lastReportedAt || null, usageType: r.usageType || null }, usage: r.usageType ? mapUsage(r.usageType) : null }
  };
}
async function s_ipqs(ip, key) {
  const d = await getJSON('https://ipqualityscore.com/api/json/ip/' + encodeURIComponent(key) + '/' + encodeURIComponent(ip) + '?strictness=1', 9000);
  if (!d || d.success === false) throw new Error((d && d.message) || '查询失败');
  const ev = [];
  if (d.proxy) ev.push({ k: 'proxy', txt: 'proxy=true（IPQS）', grade: 'C' });
  if (d.vpn) ev.push({ k: 'vpn', txt: 'vpn=true（IPQS）', grade: 'C' });
  if (d.tor) ev.push({ k: 'tor', txt: 'tor=true（IPQS）', grade: 'C' });
  if (d.recent_abuse) ev.push({ k: 'proxy', txt: 'recent_abuse=true，近期有滥用记录（IPQS）', grade: 'C' });
  return {
    id: 'ipqs', name: 'IPQualityScore', group: 'risk', keyless: false,
    say: '欺诈分 ' + (d.fraud_score != null ? d.fraud_score : '—') + '/100；proxy=' + (d.proxy ? 'yes' : 'no') +
         '；vpn=' + (d.vpn ? 'yes' : 'no') + '；tor=' + (d.tor ? 'yes' : 'no') +
         '；connection_type=' + (d.connection_type || '—') + (d.recent_abuse ? '；近期滥用' : ''),
    score: d.fraud_score != null ? Number(d.fraud_score) : null,
    fields: {
      fraud_score: d.fraud_score, proxy: !!d.proxy, vpn: !!d.vpn, tor: !!d.tor, active_vpn: !!d.active_vpn,
      recent_abuse: !!d.recent_abuse, bot_status: !!d.bot_status, connection_type: d.connection_type || null,
      isp: d.ISP || null, organization: d.organization || null, abuse_velocity: d.abuse_velocity || null
    },
    ev,
    risk: { name: 'IPQualityScore', score: d.fraud_score != null ? Number(d.fraud_score) : null, say: '欺诈分 ' + (d.fraud_score != null ? d.fraud_score : '—') + '/100（官方经验阈值：≥75 极可能代理，≥90 近期高频滥用）' },
    facts: { usage: d.connection_type ? mapUsage(d.connection_type) : null }
  };
}
async function s_ip2location(ip, key) {
  const d = await getJSON('https://api.ip2location.io/?key=' + encodeURIComponent(key) + '&ip=' + encodeURIComponent(ip), 9000);
  if (!d || d.error) throw new Error((d && d.error && d.error.error_message) || '查询失败');
  const usage = d.usage_type || (d.usage && d.usage.type) || null;
  const ptype = d.proxy && (d.proxy.proxy_type || d.proxy.type) || null;
  const fraud = d.fraud_score != null ? Number(d.fraud_score) : (d.proxy && d.proxy.fraud_score != null ? Number(d.proxy.fraud_score) : null);
  const ev = [];
  const pt = String(ptype || '').toUpperCase();
  if (/RES/.test(pt)) ev.push({ k: 'residentialProxy', txt: 'IP2Proxy proxy_type=' + ptype + '（住宅代理）', grade: 'B' });
  if (/VPN/.test(pt)) ev.push({ k: 'vpn', txt: 'IP2Proxy proxy_type=' + ptype + '（VPN）', grade: 'B' });
  if (/TOR/.test(pt)) ev.push({ k: 'tor', txt: 'IP2Proxy proxy_type=' + ptype + '（Tor）', grade: 'B' });
  if (/PUB|WEB/.test(pt)) ev.push({ k: 'proxy', txt: 'IP2Proxy proxy_type=' + ptype + '（公开代理）', grade: 'B' });
  if (/DCH|SES/.test(pt)) ev.push({ k: 'hosting', txt: 'IP2Proxy proxy_type=' + ptype + '（数据中心 / 搜索引擎）', grade: 'B' });
  return {
    id: 'ip2location', name: 'IP2Location.io / IP2Proxy', group: 'risk', keyless: false,
    say: '使用类型 ' + (usage || '—') + '；代理类型 ' + (ptype || '未标代理') + '；欺诈分 ' + (fraud == null ? '—' : fraud) + '/99',
    score: fraud,
    fields: {
      usage_type: usage, proxy_type: ptype, fraud_score: fraud, country_code: d.country_code || null,
      asn: d.asn || null, as_name: d.as || null, isp: d.isp || null, domain: d.domain || null,
      city: d.city || null, timezone: d.time_zone || null, is_proxy: !!d.is_proxy
    },
    ev,
    risk: fraud != null ? { name: 'IP2Location 欺诈分', score: fraud, say: '欺诈分 ' + fraud + '/99（商业库，口径不公开）' } : null,
    facts: { usage: usage ? mapUsage(usage) : null }
  };
}
async function s_scamalytics(ip, key, user) {
  /* Scamalytics v3：GET https://api11.scamalytics.com/v3/{username}?key=…&ip=…
     返回 { scamalytics: { status, scamalytics_score, scamalytics_risk, scamalytics_proxy:{...}, ... } }
     错误时 status=error + error 字段；旧 v2 端点作为兼容回退。 */
  const base = 'https://api11.scamalytics.com/v3/' + encodeURIComponent(user || 'ondvv');
  const url = base + '?key=' + encodeURIComponent(key) + '&ip=' + encodeURIComponent(ip);
  const pick = (x) => {
    if (!x || typeof x !== 'object') return { s: null, r: null, px: null, dc: null, ext: null, err: null };
    const inner = (x.scamalytics && typeof x.scamalytics === 'object') ? x.scamalytics : null;
    const src = inner || x;
    const s = src.scamalytics_score != null ? src.scamalytics_score
      : (src.score != null ? src.score : null);
    const r = (src.scamalytics_risk != null ? src.scamalytics_risk : (src.risk != null ? src.risk : null));
    const sp = src.scamalytics_proxy || src.proxy;
    const px = (sp && typeof sp === 'object') ? (sp.is_vpn === true || sp.is_resproxy === true) : (sp === true ? true : (sp === false || sp === 'no' ? false : null));
    const dc = (sp && typeof sp === 'object' && sp.is_datacenter != null) ? sp.is_datacenter : null;
    const ext = src.is_blacklisted_external != null ? src.is_blacklisted_external : null;
    let err = null;
    if (src.status === 'error' || src.status === 'fail' || inner === null && x.status === 'error') {
      err = src.error || src.message || ('接口返回状态 ' + src.status);
    }
    return { s, r, px, dc, ext, err };
  };
  let d = await getJSON(url, 9000);
  let p = pick(d);
  if (p.err && p.s == null) throw new Error(p.err);
  if (p.s == null) {
    const url2 = 'https://api.scamalytics.com/' + encodeURIComponent(user || 'ondvv') + '/ip/' + encodeURIComponent(ip) + '?key=' + encodeURIComponent(key);
    const d2 = await getJSON(url2, 9000).catch(() => null);
    const p2 = pick(d2);
    if (p2.err && p2.s == null) throw new Error(p2.err);
    if (p2.s != null) { d = d2; p = p2; }
  }
  if (p.s == null) {
    const raw = d && typeof d === 'object' ? Object.keys(d).join(', ') : String(d);
    throw new Error('返回里没有评分字段（含：' + raw + '）');
  }
  const num = Number(p.s);
  if (!isFinite(num)) throw new Error('评分不是数字：' + String(p.s));
  const riskTxt = p.r || (num >= 90 ? 'very high' : num >= 60 ? 'high' : num >= 20 ? 'medium' : 'low');
  return {
    id: 'scamalytics', name: 'Scamalytics', group: 'risk', keyless: false,
    say: '欺诈风险分 ' + num + '/100（' + riskTxt + '）'
      + (p.px != null ? '；代理 ' + (p.px ? '是' : '否') : '')
      + (p.dc != null ? '；数据中心 ' + (p.dc ? '是' : '否') : ''),
    score: num,
    fields: { score: num, risk: p.r || null, proxy: p.px, datacenter: p.dc, external_blacklist: p.ext, status: (d && d.scamalytics && d.scamalytics.status) || (d && d.status) || null },
    ev: [],
    risk: { name: 'Scamalytics', score: num, say: '欺诈风险分 ' + num + '/100（0–19 低 / 20–59 中 / 60+ 高）' }
  };
}
async function s_greynoise(ip, key) {
  const d = await getJSON('https://api.greynoise.io/v3/community/' + encodeURIComponent(ip), 9000, { key: key });
  const cls = String(d.classification || 'unknown');
  const ev = [];
  if (cls === 'malicious') ev.push({ k: 'proxy', txt: 'GreyNoise 判定 malicious（恶意扫描 / 攻击）', grade: 'B' });
  return {
    id: 'greynoise', name: 'GreyNoise', group: 'risk', keyless: false,
    say: '分类 ' + cls + (d.noise ? '；noise=true（被扫到）' : '；noise=false') + (d.riot ? '；riot=true（常见良性服务）' : '') +
         (d.last_seen ? '；最近 ' + d.last_seen : '') + (d.name ? '；' + d.name : ''),
    score: null,
    fields: { classification: cls, noise: !!d.noise, riot: !!d.riot, name: d.name || null, last_seen: d.last_seen || null, message: d.message || null },
    ev,
    facts: { abuse: { scanner: cls === 'malicious', confidence: null } }
  };
}

/* 用途字段归一化（IP2Location / IPQS 的枚举 → ISP / MOB / COM / DCH / SES / RES） */
function mapUsage(u) {
  const s = String(u || '').toLowerCase();
  if (!s) return null;
  if (/isp|fixed line|residential|res|broadband|dsl|cable/.test(s)) return 'ISP';
  if (/mob|cellular|wireless/.test(s)) return 'MOB';
  if (/dch|data ?cent|hosting/.test(s)) return 'DCH';
  if (/ses|search engine/.test(s)) return 'SES';
  if (/gov|mil|edu|org|com|business/.test(s)) return 'COM';
  return s.toUpperCase().slice(0, 6);
}

/* ---------------- 主函数 ---------------- */
module.exports = async function (req, res) {
  const started = Date.now();
  const q = (req.query && req.query.ip) || '';
  const xff = String((req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) || '').split(',')[0].trim();
  const ip = String(q || xff).trim().replace(/^\[|\]$/, '');
  const explicit = !!String(q || '').trim();          /* 显式 ?ip= 才允许被缓存 */

  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', explicit
    ? 'public, s-maxage=300, stale-while-revalidate=60'
    : 'no-store');
  res.setHeader('access-control-allow-origin', '*');

  if (!ip || (!isIPv4(ip) && !isIPv6(ip)) || isPrivate(ip)) {
    res.statusCode = 200;
    return res.end(JSON.stringify({ ip: ip || null, ok: false, error: '请传入一个公网 IPv4 / IPv6 地址（?ip=）', apiVersion: V }));
  }

  if (explicit) {
    const hit = cacheGet(ip);
    if (hit) {
      res.setHeader('x-ondvv-cache', 'HIT');
      res.statusCode = 200;
      return res.end(hit.body);
    }
  }

  const out = {
    ip, ok: true, apiVersion: V, queriedAt: new Date().toISOString(),
    degraded: false, factors: [], sources: [], blacklist: null,
    evidence: [], votes: { proxy: { yes: [], no: [] } }, riskScores: [],
    facts: {}, intel: { sources: [] },
    geo: {}, basic: { ip }, coverage: { ok: 0, total: 0 }, notes: [], errors: []
  };
  const errors = out.errors;
  const notes = out.notes;

  /* 并发查无密钥来源 */
  /* 第一层：无密钥来源全部并发 */
  const pPc = s_proxycheck(ip, process.env.PROXYCHECK_KEY).catch(e => ({ __err: 'proxycheck.io: ' + e.message }));
  const pIa = s_ipapi(ip).catch(e => ({ __err: 'ip-api: ' + e.message }));
  const pIis = s_ipapis(ip, process.env.IPAPIIS_KEY).catch(e => ({ __err: 'ipapi.is: ' + e.message }));
  const pWh = s_ipwho(ip).catch(e => ({ __err: 'ipwho.is: ' + e.message }));
  const pSb = s_ipsb(ip).catch(e => ({ __err: 'ip.sb: ' + e.message }));
  const pRd = s_rdap(ip).catch(e => ({ __err: 'RDAP: ' + e.message }));
  const pNet = s_ripenet(ip).catch(e => ({ __err: 'RIPEstat BGP: ' + e.message }));
  const pPtr = s_ptr(ip).catch(e => ({ __err: 'rDNS: ' + e.message }));
  const pSfs = s_sfs(ip).catch(e => ({ __err: 'StopForumSpam: ' + e.message }));
  const pOtx = s_otx(ip).catch(e => ({ __err: 'AlienVault OTX: ' + e.message }));

  function asnFrom(r) {
    if (!r || r.__err) return null;
    if (r.fields && r.fields.asn) return String(r.fields.asn).replace(/^AS/i, '');
    if (r.facts && r.facts.bgpAsns && r.facts.bgpAsns[0]) return String(r.facts.bgpAsns[0]).replace(/^AS/i, '');
    return null;
  }
  /* ASN 一旦从任一来源拿到，立刻并行发起依赖它的三个查询，不等最慢的那个源 */
  const asnP = new Promise(resolve => {
    let done = false;
    const take = a => { if (!done && a) { done = true; resolve(a); } };
    [pPc, pIa, pIis, pWh, pSb, pNet].forEach(p => p.then(r => take(asnFrom(r))).catch(() => {}));
    setTimeout(() => { if (!done) { done = true; resolve(null); } }, 7000);
  });
  const prefixP = pNet.then(r => (r && r.facts && r.facts.bgpPrefix) || null).catch(() => null);
  const asn = await asnP;
  const [asOv, rpki, pdb, prefix] = await Promise.all([
    asn ? s_ripeas(asn).catch(e => ({ __err: 'RIPEstat AS: ' + e.message })) : Promise.resolve({ __err: '未取得 ASN，已跳过' }),
    prefixP.then(pf => (asn && pf) ? s_rpki(asn, pf).catch(e => ({ __err: 'RIPEstat RPKI: ' + e.message })) : { __err: '未取得 ASN / 前缀，已跳过' }),
    asn ? s_pdb(asn).catch(e => ({ __err: 'PeeringDB: ' + e.message })) : Promise.resolve({ __err: '未取得 ASN，已跳过' }),
    prefixP
  ]);
  const [pc, ia, iis, wh, sb, rd, net, ptr, sfs, otx] = await Promise.all([pPc, pIa, pIis, pWh, pSb, pRd, pNet, pPtr, pSfs, pOtx]);

  /* 可选的密钥来源 */
  const opt = [];
  const tasks = [];
  if (process.env.IPINFO_TOKEN) tasks.push(['IPinfo', s_ipinfo(ip, process.env.IPINFO_TOKEN)]);
  if (process.env.IPREGISTRY_KEY) tasks.push(['ipregistry', s_ipregistry(ip, process.env.IPREGISTRY_KEY)]);
  if (process.env.ABUSEIPDB_KEY) tasks.push(['AbuseIPDB', s_abuseipdb(ip, process.env.ABUSEIPDB_KEY)]);
  if (process.env.IPQS_KEY) tasks.push(['IPQualityScore', s_ipqs(ip, process.env.IPQS_KEY)]);
  if (process.env.IP2LOCATION_KEY) tasks.push(['IP2Location.io', s_ip2location(ip, process.env.IP2LOCATION_KEY)]);
  if (process.env.SCAMALYTICS_KEY) tasks.push(['Scamalytics', s_scamalytics(ip, process.env.SCAMALYTICS_KEY, process.env.SCAMALYTICS_USER)]);
  if (process.env.GREYNOISE_KEY) tasks.push(['GreyNoise', s_greynoise(ip, process.env.GREYNOISE_KEY)]);
  if (tasks.length) {
    const got = await Promise.all(tasks.map(t => t[1].catch(e => ({ __err: t[0] + ': ' + e.message }))));
    got.forEach(g => opt.push(g));
  } else {
    notes.push('未配置任何密钥来源（IPinfo / ipregistry / AbuseIPDB / IPQualityScore / IP2Location.io / Scamalytics / GreyNoise）。' +
      '配置对应环境变量后会自动启用；未配置时这些项在页面上标为「未配置」，不会伪造数据。');
  }

  /* ---------- 汇总 ---------- */
  const all = [pc, ia, iis, wh, sb, rd, net, asOv, rpki, pdb].concat(opt);

  function absorb(r) {
    if (!r || r.__err) return false;
    if (r.geo) {
      Object.keys(r.geo).forEach(k => {
        const v = r.geo[k];
        if (v == null || v === '') return;
        if (out.geo[k] == null) out.geo[k] = v;
      });
    }
    if (r.facts) {
      Object.keys(r.facts).forEach(k => {
        const v = r.facts[k];
        if (v == null) return;
        if (k === 'abuse') {
          out.facts.abuse = Object.assign({}, out.facts.abuse || {}, v);
          return;
        }
        if (k === 'usage' && out.facts.usage) return;
        if (k === 'asnType' && out.facts.asnType) return;
        out.facts[k] = v;
      });
    }
    (r.ev || []).forEach(e => {
      out.evidence.push({ k: e.k, src: r.name, txt: e.txt, grade: e.grade || 'C' });
    });
    if (r.risk && r.risk.score != null) out.riskScores.push(r.risk);
    else if (r.risk) out.riskScores.push(r.risk);
    (r.risks || []).forEach(x => out.riskScores.push(x));
    if (r.vote) {
      if (r.vote.v) out.votes.proxy.yes.push(r.name);
      else out.votes.proxy.no.push(r.name);
    }
    if (r.pdb) out.pdb = r.pdb;
    return true;
  }

  all.forEach(r => {
    if (r && r.__err) { errors.push(r.__err); out.sources.push({ id: null, name: r.__err.split(':')[0], group: 'other', ok: false, say: r.__err }); return; }
  });
  /* 逐源登记（保持顺序稳定） */
  const named = [[pc, 'proxycheck', 'proxycheck.io', 'type'], [ia, 'ipapi', 'ip-api', 'type'], [iis, 'ipapis', 'ipapi.is', 'type'],
    [wh, 'who', 'ipwho.is', 'type'], [sb, 'ipsb', 'ip.sb', 'type'], [rd, 'rdap', 'RDAP 注册库', 'reg'],
    [net, 'ripe', 'RIPEstat BGP', 'reg'], [asOv, 'ripeas', 'RIPEstat AS 概览', 'reg'], [rpki, 'rpki', 'RIPEstat RPKI', 'reg'],
    [pdb, 'pdb', 'PeeringDB', 'type'], [sfs, 'sfs', 'StopForumSpam', 'risk'], [otx, 'otx', 'AlienVault OTX', 'risk']];
  if (otx && otx.__err) errors.push(otx.__err);
  if (sfs && sfs.__err) errors.push(sfs.__err);
  opt.forEach(o => {
    if (o && !o.__err) named.push([o, o.id, o.name, o.group]);
  });

  named.forEach(([r, id, name, group]) => {
    if (!r) return;
    if (r.__err) { out.sources.push({ id, name, group, ok: false, keyless: true, say: r.__err }); return; }
    out.sources.push({
      id, name, group: r.group || group, ok: true, keyless: r.keyless !== false,
      ms: null, say: r.say || '', score: r.score == null ? null : r.score, fields: r.fields || {}
    });
  });
  /* rDNS 单独登记（返回结构不同） */
  if (ptr && ptr.__err) {
    out.sources.push({ id: 'ptr', name: 'rDNS (DoH)', group: 'reg', ok: false, keyless: true, say: ptr.__err });
    errors.push(ptr.__err);
  } else if (ptr) {
    out.sources.push({ id: 'ptr', name: 'rDNS (DoH)', group: 'reg', ok: true, keyless: true, say: ptr.ptr ? ('PTR ' + ptr.ptr) : '该地址没有 PTR 记录', fields: { ptr: ptr.ptr } });
    out.basic.hostname = ptr.ptr || null;
  }

  all.concat([ptr]).forEach(absorb);

  /* ---------- 兼容字段 ---------- */
  out.basic.asn = asn ? 'AS' + asn : null;
  out.basic.hostname = out.basic.hostname || null;
  /* 黑名单：只汇总本次请求真正查到的 HTTP 源，没查到的源不写进列表，也不拿 DNSBL 猜测 */
  {
    const lists = [];
    const add = (name, hit) => { if (hit === null || hit === undefined) return; lists.push({ name, hit: !!hit }); };
    if (iis && !iis.__err && iis.fields && typeof iis.fields.is_abuser === 'boolean') add('ipapi.is · is_abuser', iis.fields.is_abuser);
    if (sfs && !sfs.__err && sfs.fields && typeof sfs.fields.appears === 'boolean') add('StopForumSpam', sfs.fields.appears);
    const pickOpt = id => opt.find(o => o && !o.__err && o.id === id) || null;
    const scam = pickOpt('scamalytics');
    if (scam && scam.fields && scam.fields.external_blacklist != null) {
      const v = scam.fields.external_blacklist;
      add('Scamalytics · 外部黑名单', v === true || v === 'yes' || (Number.isFinite(Number(v)) && Number(v) > 0));
    }
    const aip = pickOpt('abuseipdb');
    if (aip && aip.fields && aip.fields.abuseConfidenceScore != null) {
      add('AbuseIPDB · 滥用置信度 ≥25', Number(aip.fields.abuseConfidenceScore) >= 25);
    }
    const ipr = pickOpt('ipregistry');
    if (ipr && ipr.fields && typeof ipr.fields.is_abuser === 'boolean') {
      add('ipregistry · 滥用 / 威胁标记', ipr.fields.is_abuser);
    }
    if (lists.length) {
      const hitNames = lists.filter(l => l.hit).map(l => l.name);
      out.blacklist = { lists, hits: hitNames.length, names: hitNames.length ? hitNames : lists.map(l => l.name) };
    } else {
      out.blacklist = null;
    }
  }
  notes.push('黑名单只统计本次真正查到的 HTTP 源（StopForumSpam、ipapi.is is_abuser、Scamalytics 外部黑名单、AbuseIPDB，以及浏览器端的 ipregistry）；' +
    '不查 Spamhaus 等 DNSBL（公共解析器会被它们拒绝），没查到的源不列入、不猜测。');

  /* factors 兼容旧前端 */
  const f = out.facts;
  out.factors.push({ label: '网络类型', value: (f.proxycheckType || f.pdbType || '未知'), hit: null, bad: false, sources: [] });
  if (f.datacenter) out.factors.push({ label: '服务器 / 机房托管', value: '是', hit: true, bad: true, sources: ['ipapis'] });
  if (out.votes.proxy.yes.length) out.factors.push({ label: '代理', value: '是', hit: true, bad: true, sources: out.votes.proxy.yes });
  if ((out.evidence || []).some(e => e.k === 'vpn')) out.factors.push({ label: 'VPN / 匿名服务', value: '是', hit: true, bad: true, sources: out.evidence.filter(e => e.k === 'vpn').map(e => e.src) });
  if ((out.evidence || []).some(e => e.k === 'tor')) out.factors.push({ label: 'Tor 出口', value: '是', hit: true, bad: true, sources: out.evidence.filter(e => e.k === 'tor').map(e => e.src) });
  if ((out.evidence || []).some(e => e.k === 'residentialProxy')) out.factors.push({ label: '住宅代理', value: '是', hit: true, bad: true, sources: out.evidence.filter(e => e.k === 'residentialProxy').map(e => e.src) });
  if ((out.evidence || []).some(e => e.k === 'mobile')) out.factors.push({ label: '移动网络', value: '是', hit: true, bad: false, sources: out.evidence.filter(e => e.k === 'mobile').map(e => e.src) });

  /* ---------- 覆盖度 ---------- */
  const kk = out.sources.filter(s => s.ok).length;
  out.coverage = { ok: kk, total: out.sources.length };
  out.degraded = kk < 6;
  if (out.degraded) notes.push('可用来源偏少（' + kk + '/' + out.sources.length + '），结论按更保守一侧给出。');

  /* intel.sources：归一化「来源 → 取到的字段」，供页面来源清单直接展示 */
  out.intel.sources = out.sources.filter(s => s.ok).map(s => ({ id: s.id, name: s.name, fields: Object.keys(s.fields || {}) }));
  out.elapsedMs = Date.now() - started;

  const body = JSON.stringify(out);
  /* 只留「查干净」的响应：后端整体成功且来源够（未 degraded）。
     失败的查询缓存下来，5 分钟内每个人都会看到残缺结论。 */
  if (explicit && out.ok && !out.degraded) {
    cacheSet(ip, body);
    res.setHeader('x-ondvv-cache', 'MISS');
  }

  res.statusCode = 200;
  return res.end(body);
};
