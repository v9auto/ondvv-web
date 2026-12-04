// GET /api/ip?ip=<public IPv4/IPv6> — aggregates IP reputation sources
// server-side and returns one normalized report. No keys, no private data:
// the queried IP is the only input, and only public addresses are accepted.
//
// shortcut: rate limit, quota fuse and the 24h result cache live in
// per-instance memory, so they are best-effort on warm Vercel instances
// only; upgrade to Vercel KV if this ever needs to be strict.

const UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126 Safari/537.36";

// ---------- validation: public addresses only ----------
function ipv4Private(a, b) {
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||       // CGNAT
    (a === 169 && b === 254) ||                  // link-local
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 0 || b === 168)) ||
    (a === 198 && (b === 18 || b === 19)) ||     // benchmarking
    a >= 224                                       // multicast + reserved + docs
  );
}
function parsePublicIp(raw) {
  if (typeof raw !== "string") return null;
  const ip = raw.trim();
  if (!ip || ip.length > 45) return null;
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const p = v4.slice(1).map(Number);
    if (p.some((n) => n > 255)) return null;
    return ipv4Private(p[0], p[1]) ? null : { ip, v4: true };
  }
  if (!/^[0-9a-fA-F:]+$/.test(ip) || !ip.includes(":")) return null;
  const mapped = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (mapped) return parsePublicIp(mapped[1]);
  const lower = ip.toLowerCase();
  if (
    lower === "::" || lower === "::1" ||
    /^fe[89ab]/.test(lower) ||                   // link-local
    /^f[cd]/.test(lower) ||                      // unique-local
    lower.startsWith("ff") ||                    // multicast
    lower.startsWith("2001:db8")                 // documentation
  ) return null;
  // rough structural check: at most one "::", groups of <=4 hex digits
  if ((ip.match(/::/g) || []).length > 1) return null;
  if (ip.split(":").some((g) => g.length > 4)) return null;
  return { ip, v4: false };
}

// ---------- protections: rate limit + quota fuse + result cache ----------
const DAY = 86400000;
const cache = new Map();      // ip -> {at, body}
const hits = new Map();       // visitor -> [timestamps]
const quota = new Map();      // source -> {day, n}
const QUOTA = { proxycheck: 90, ipapi: 40000, ipapiIs: 900, scamalytics: 400 };
function rateLimited(visitor) {
  const now = Date.now();
  const list = (hits.get(visitor) || []).filter((t) => now - t < 60000);
  list.push(now);
  hits.set(visitor, list);
  return list.length > 20; // 20 queries / minute / visitor
}
function quotaOk(source) {
  const day = new Date().toISOString().slice(0, 10);
  const q = quota.get(source);
  if (!q || q.day !== day) { quota.set(source, { day, n: 1 }); return true; }
  q.n += 1;
  return q.n <= (QUOTA[source] || Infinity);
}

// ---------- fetch helpers ----------
async function fetchJson(url, ms = 9000) {
  try {
    const r = await fetch(url, { headers: { "User-Agent": UA, Accept: "application/json" }, signal: AbortSignal.timeout(ms) });
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; }
}
async function fetchText(url, ms = 9000) {
  try {
    const r = await fetch(url, { headers: { "User-Agent": UA }, signal: AbortSignal.timeout(ms) });
    if (!r.ok) return null;
    return await r.text();
  } catch { return null; }
}
const rec = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : null);
const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
const str = (v) => (typeof v === "string" && v ? v : null);
const stripHtml = (h) => h.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<style[\s\S]*?<\/style>/gi, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
function scamFactor(text, label) {
  const m = text.match(new RegExp(label + "\\s+(Yes|No|Unknown)", "i"));
  if (!m) return null;
  return m[1].toLowerCase() === "yes" ? true : m[1].toLowerCase() === "no" ? false : null;
}

// ---------- verdicts ----------
const L3_TYPE = {
  residential: "住宅宽带", isp: "住宅宽带", business: "商业宽带",
  hosting: "机房托管", datacenter: "机房托管", isp_proxy: "ISP 代理",
  mobile: "移动网络", education: "教育网", government: "政府机构", unknown: "未知",
};
function residentialVerdict(l3, pc, ipApi) {
  const t = str(l3?.type);
  const ev = [];
  if (t) ev.push(`layer3intel 类型：${L3_TYPE[t] || t}`);
  if (pc?.type) ev.push(`proxycheck 类型：${pc.type}`);
  if (ipApi) ev.push(`ip-api：${ipApi.hosting ? "标记为托管" : "未标记托管"}${ipApi.proxy ? "、标记为代理" : ""}`);
  if (t === "residential" || t === "isp") return { label: "真家宽", tone: "green", evidence: ev };
  if (t === "isp_proxy") return { label: "ISP 代理 · 伪家宽", tone: "red", evidence: ev };
  if (t === "hosting" || t === "datacenter") return { label: "机房托管", tone: "red", evidence: ev };
  if (t === "business") return { label: "商业宽带", tone: "amber", evidence: ev };
  if (t === "mobile") return { label: "移动网络", tone: "amber", evidence: ev };
  if (pc?.type === "Residential") return { label: "真家宽", tone: "green", evidence: ev };
  if (ipApi && !ipApi.hosting && !ipApi.proxy) return { label: "倾向宽带 · 未确证", tone: "amber", evidence: ev };
  return { label: "无法判定", tone: "grey", evidence: ev };
}
function scenes(verdict, risk, flags) {
  // Experience rules over real signals only (type / proxy flags / risk) —
  // labelled as experience judgement on the page, never as measured fact.
  const bad = verdict.tone === "red" || (risk !== null && risk >= 50) || flags?.hosting || flags?.proxy;
  const good = verdict.label === "真家宽" && risk !== null && risk < 25 && !flags?.proxy;
  if (bad) return { ai: "易触发风控", streaming: "常被识别 / 限制" };
  if (good) return { ai: "较友好", streaming: "通常可解锁" };
  return { ai: "视平台而定", streaming: "视平台而定" };
}

// ---------- handler ----------
module.exports = async function handler(req, res) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  const visitor = (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket?.remoteAddress || "unknown";
  if (rateLimited(visitor)) {
    res.statusCode = 429;
    return res.end(JSON.stringify({ error: "查询太频繁，请稍后再试。" }));
  }
  const parsed = parsePublicIp(req.query?.ip || "");
  if (!parsed) {
    res.statusCode = 400;
    return res.end(JSON.stringify({ error: "只接受有效的公网 IPv4 / IPv6 地址。" }));
  }
  const { ip } = parsed;
  const hit = cache.get(ip);
  if (hit && Date.now() - hit.at < DAY) {
    res.setHeader("Cache-Control", "public, s-maxage=86400, stale-while-revalidate=604800");
    res.setHeader("X-Cache", "memory");
    return res.end(hit.body);
  }
  const enc = encodeURIComponent(ip);
  const usePc = quotaOk("proxycheck"), useScam = quotaOk("scamalytics"), useIs = quotaOk("ipapiIs");
  const [l3, scamHtml, pcRaw, ipApiRaw, isRaw, ctRaw, rdapRaw, ripeRaw] = await Promise.all([
    fetchJson(`https://api.layer3intel.com/open/${enc}`),
    useScam ? fetchText(`https://scamalytics.com/ip/${enc}`) : null,
    usePc ? fetchJson(`https://proxycheck.io/v2/${enc}?vpn=1&asn=1&risk=1`) : null,
    quotaOk("ipapi") ? fetchJson(`http://ip-api.com/json/${enc}?fields=status,country,regionName,city,isp,org,as,proxy,hosting,mobile,query`) : null,
    useIs ? fetchJson(`https://api.ipapi.is/?q=${enc}`) : null,
    fetchJson(`https://api.cleantalk.org/?method_name=ip_info&ip=${enc}`),
    fetchJson(`https://rdap.db.ripe.net/ip/${enc}`).then((v) => v ?? fetchJson(`https://rdap.arin.net/registry/ip/${enc}`)),
    fetchJson(`https://stat.ripe.net/data/network-info/data.json?resource=${enc}`),
  ]);

  const l3r = rec(l3), l3Risk = rec(l3r?.risk), l3Flags = rec(l3r?.flags), l3Loc = rec(l3r?.location), l3Net = rec(l3r?.network);
  const pc = rec(rec(pcRaw)?.[ip]);
  const ipApi = rec(ipApiRaw)?.status === "success" ? rec(ipApiRaw) : null;
  const scamText = scamHtml ? stripHtml(scamHtml) : null;
  let scamScore = null, scamLevel = null;
  const scamLists = [];
  if (scamText) {
    const m = scamText.match(/Fraud Score:\s*(\d+)/i);
    if (m) scamScore = Number(m[1]);
    const lm = scamText.match(/Fraud Risk\s+(Very Low|Low|Medium|High|Very High)/i);
    if (lm) scamLevel = lm[1];
    for (const name of ["Firehol", "IPsum", "Spamhaus", "X4Bnet Spambot", "IP2ProxyLite"]) {
      const hitFlag = scamFactor(scamText, name);
      if (hitFlag !== null) scamLists.push({ name, hit: hitFlag });
    }
  }
  const scamFactors = scamText ? {
    server: scamFactor(scamText, "Server"), publicProxy: scamFactor(scamText, "Public Proxy"),
    webProxy: scamFactor(scamText, "Web Proxy"), vpn: scamFactor(scamText, "Anonymizing VPN"),
    tor: scamFactor(scamText, "Tor Exit Node"), resProxy: scamFactor(scamText, "Residential Proxy"),
    robot: scamFactor(scamText, "Search Engine Robot"),
  } : null;

  const signals = [];
  if (num(l3Risk?.score) !== null) signals.push({ v: l3Risk.score, w: 3 });
  if (scamScore !== null) signals.push({ v: scamScore, w: 3 });
  if (num(pc?.risk) !== null) signals.push({ v: pc.risk, w: 2 });
  const risk = signals.length
    ? Math.round(signals.reduce((s, x) => s + x.v * x.w, 0) / signals.reduce((s, x) => s + x.w, 0))
    : null;
  const purity = risk === null ? null : 100 - risk;
  const lowShare = signals.length
    ? Math.round((signals.filter((x) => x.v <= 25).length / signals.length) * 100)
    : null;
  const verdict = residentialVerdict(l3r, pc, ipApi);
  const blacklistHits = scamText ? scamLists.filter((l) => l.hit).length : null;

  const rdap = rec(rdapRaw);
  const rdapEvent = Array.isArray(rdap?.events) ? rdap.events.find((e) => e?.eventAction === "registration") : null;
  const ripeData = rec(rec(ripeRaw)?.data);
  const ct = rec(rec(ctRaw)?.data)?.[ip];

  const body = JSON.stringify({
    ip,
    queriedAt: new Date().toISOString(),
    degraded: !(l3r && scamScore !== null && pc),
    scores: { purity, risk, lowShare },
    residential: verdict,
    scenes: scenes(verdict, risk, l3Flags),
    blacklist: { hits: blacklistHits, lists: scamLists },
    geo: {
      country: str(l3Loc?.country) || str(ipApi?.country) || str(ct?.country_code),
      region: str(l3Loc?.region) || str(ipApi?.regionName),
      city: str(l3Loc?.city) || str(ipApi?.city),
      timezone: str(l3Loc?.timezone),
      org: str(l3Net?.company) || str(l3Net?.name) || str(ipApi?.org) || str(isRaw?.company?.name),
      asn: l3Net?.asn ? `AS${l3Net.asn}` : str(ipApi?.as)?.split(" ")[0] || (Array.isArray(ripeData?.asns) && ripeData.asns[0] ? `AS${ripeData.asns[0]}` : null),
      prefix: str(l3Net?.prefix) || str(ripeData?.prefix),
      hostname: str(isRaw?.hostname),
    },
    sources: [
      { id: "layer3", name: "layer3intel", ok: !!l3r, score: num(l3Risk?.score), main: l3r ? `${L3_TYPE[str(l3r.type)] || l3r.type}` : null, note: l3Risk ? `Risk ${l3Risk.score} · ${l3Risk.level || ""}` : null, group: "risk" },
      { id: "scam", name: "Scamalytics", ok: scamScore !== null, score: scamScore, main: scamScore !== null ? `欺诈分 ${scamScore}` : null, note: scamLevel ? `Fraud Risk ${scamLevel}` : null, group: "risk", factors: scamFactors },
      { id: "proxycheck", name: "proxycheck", ok: !!pc, score: num(pc?.risk), main: pc ? `risk ${pc.risk}` : null, note: pc ? `${pc.type || ""}${pc.proxy === "yes" ? " · 代理" : ""}` : null, group: "risk" },
      { id: "ipapi", name: "ip-api", ok: !!ipApi, score: null, main: ipApi ? (ipApi.hosting ? "托管标记" : "无托管标记") : null, note: ipApi ? (ipApi.proxy ? "代理标记" : "无代理标记") : null, group: "type" },
      { id: "ipapiis", name: "ipapi.is", ok: !!rec(isRaw)?.company, score: null, main: rec(isRaw)?.company ? str(isRaw.company.name) : null, note: rec(isRaw)?.asn ? str(isRaw.asn) : null, group: "type" },
      { id: "cleantalk", name: "CleanTalk", ok: !!ct, score: null, main: ct ? str(ct.country_name) || str(ct.country_code) : null, note: ct ? "地理交叉校验" : null, group: "type" },
      { id: "rdap", name: "RDAP", ok: !!rdap, score: null, main: rdap ? str(rdap.name) : null, note: rdap ? [str(rdap.country), rdapEvent ? `注册 ${String(rdapEvent.eventDate).slice(0, 10)}` : null].filter(Boolean).join(" · ") : null, group: "reg" },
      { id: "ripe", name: "RIPEstat", ok: !!ripeData, score: null, main: ripeData?.prefix ? str(ripeData.prefix) : null, note: Array.isArray(ripeData?.asns) && ripeData.asns.length ? `源 ASN ${ripeData.asns.join(", ")}` : null, group: "reg" },
    ],
    layer3: l3r ? {
      type: str(l3r.type), riskReasons: Array.isArray(l3Risk?.reasons) ? l3Risk.reasons : [],
      flags: l3Flags, networkType: str(l3Net?.type), rpki: str(l3Net?.rpki),
      registered: str(l3Net?.registered), exits24: num(rec(l3r.proxy_map)?.exits_24),
    } : null,
  });
  cache.set(ip, { at: Date.now(), body });
  res.setHeader("Cache-Control", "public, s-maxage=86400, stale-while-revalidate=604800");
  return res.end(body);
};
