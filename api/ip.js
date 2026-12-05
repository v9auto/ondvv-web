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

// ---------- five-layer cross-check helpers ----------
// IP arithmetic on BigInt so v4 and v6 share one containment check.
function expandV6(ip) {
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const parse = (s) => (s ? s.split(":").map((g) => parseInt(g, 16)) : []);
  let groups;
  if (halves.length === 2) {
    const l = parse(halves[0]), r = parse(halves[1]);
    const fill = 8 - l.length - r.length;
    if (fill < 0) return null;
    groups = [...l, ...Array(fill).fill(0), ...r];
  } else groups = parse(ip);
  if (groups.length !== 8 || groups.some((n) => !Number.isFinite(n) || n < 0 || n > 65535)) return null;
  return groups;
}
function ipToBigInt(ip) {
  if (ip.includes(".")) {
    const p = ip.split(".").map(Number);
    if (p.length !== 4 || p.some((n) => !Number.isFinite(n))) return null;
    return p.reduce((a, n) => a * 256n + BigInt(n), 0n);
  }
  const groups = expandV6(ip);
  return groups ? groups.reduce((a, n) => a * 65536n + BigInt(n), 0n) : null;
}
// Unparseable input returns true: never accuse a segment on bad data.
function prefixWithinRange(prefix, start, end) {
  const m = String(prefix).match(/^(.+)\/(\d+)$/);
  if (!m) return true;
  const base = ipToBigInt(m[1]), lo = ipToBigInt(start), hi = ipToBigInt(end);
  if (base === null || lo === null || hi === null) return true;
  const bits = m[1].includes(".") ? 32n : 128n;
  const len = BigInt(m[2]);
  if (len > bits) return true;
  return base >= lo && base + (1n << (bits - len)) - 1n <= hi;
}
function ptrNameFor(ip, isV4) {
  if (isV4) return ip.split(".").reverse().join(".") + ".in-addr.arpa";
  const groups = expandV6(ip);
  if (!groups) return null;
  const nibbles = groups.map((g) => g.toString(16).padStart(4, "0")).join("");
  return nibbles.split("").reverse().join(".") + ".ip6.arpa";
}
async function fetchPtr(name) {
  const g = await fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=PTR`);
  const ans = Array.isArray(g?.Answer) ? g.Answer.find((a) => a?.type === 12) : null;
  if (ans?.data) return String(ans.data).replace(/\.$/, "");
  try { // Cloudflare DoH needs its own Accept header, fetchJson cannot send it
    const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=PTR`, {
      headers: { "User-Agent": UA, Accept: "application/dns-json" }, signal: AbortSignal.timeout(9000),
    });
    if (r.ok) {
      const j = await r.json();
      const a = Array.isArray(j?.Answer) ? j.Answer.find((x) => x?.type === 12) : null;
      if (a?.data) return String(a.data).replace(/\.$/, "");
    }
  } catch { /* no PTR is an honest result, not an error */ }
  return null;
}
function pdbSignal(infoType) {
  if (!infoType) return "na";
  if (infoType === "Cable/DSL/ISP") return "resi";
  if (infoType === "Data Center" || infoType === "Content") return "host";
  return "neutral";
}
const RDNS_RESI = new Set(["cpe", "pool", "dyn", "dhcp", "res", "resi", "residential", "broadband", "adsl", "dsl", "vdsl", "fiber", "fibre", "home", "cust", "customer", "client", "pppoe", "bras", "cable"]);
const RDNS_HOST = new Set(["vps", "server", "srv", "host", "hosting", "hosted", "dedicated", "dedi", "cloud", "node", "colo", "datacenter"]);
function rdnsSignal(host) {
  if (!host) return "na";
  const toks = host.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (toks.some((t) => RDNS_HOST.has(t))) return "host";
  if (toks.some((t) => RDNS_RESI.has(t))) return "resi";
  return "neutral";
}
// Conservative verdict over the five layer signals; never forces a call.
function fiveLayerVerdict(rows, mismatch) {
  const byId = Object.fromEntries(rows.map((r) => [r.id, r.signal]));
  if (mismatch) return { label: "广播 / 换段嫌疑", tone: "red", reasons: [mismatch], conflicts: ["bgp"] };
  // A layer whose own sources disagree can never support a 一致 conclusion.
  const conflictRow = rows.find((r) => r.signal === "conflict");
  if (conflictRow) return { label: "证据不足", tone: "grey", conflicts: [conflictRow.id], reasons: [`各家说法相反，没法定论：${conflictRow.evidence}，先不下结论`] };
  if (byId.commercial === "resi" && (byId.peeringdb === "host" || byId.rdns === "host")) {
    const reasons = [];
    if (byId.peeringdb === "host") reasons.push("有商业库说它是住宅，但 PeeringDB 里这家运营商自报是机房 / 内容网络");
    if (byId.rdns === "host") reasons.push("有商业库说它是住宅，但它的反向域名是服务器式的命名");
    return { label: "疑似 geofeed 洗白机房", tone: "red", reasons, conflicts: ["commercial"] };
  }
  if (rows.filter((r) => r.signal !== "na").length < 3)
    return { label: "证据不足", tone: "grey", reasons: ["能用的证据不到三层，先不下结论"], conflicts: [] };
  const resiRows = rows.filter((r) => r.signal === "resi");
  const hostRows = rows.filter((r) => r.signal === "host");
  if (resiRows.length && hostRows.length) {
    const minority = resiRows.length <= hostRows.length ? resiRows : hostRows;
    const names = (rs) => rs.map((r) => r.name).join("、");
    return { label: "证据不足", tone: "grey", reasons: [`各层说法相反：${names(resiRows)}指向住宅，${names(hostRows)}指向非住宅，没法定论，先不下结论`], conflicts: minority.map((r) => r.id) };
  }
  return {
    label: "一致", tone: "green", conflicts: [],
    reasons: [resiRows.length ? "各层一致，都指向住宅网络" : hostRows.length ? "各层一致，都指向非住宅（机房 / 代理）网络" : "各层说法互相吻合，没有冲突"],
  };
}
// plain-language dictionaries for the five-layer panel
const RDAP_TYPE_ZH = { "DIRECT ALLOCATION": "直接分配", "DIRECT ASSIGNMENT": "直接指派", "LEGACY": "历史分配" };
const PDB_TYPE_ZH = { "Cable/DSL/ISP": "宽带运营商", "Data Center": "机房", "Content": "内容分发网络", "NSP": "网络服务商", "Enterprise": "企业", "Educational/Research": "教育科研", "Route Server": "路由服务器", "Non-Profit": "非营利组织", "Government": "政府机构", "Exchange": "互联网交换中心" };
const PDB_SCOPE_ZH = { "Global": "业务遍布全球", "Regional": "业务覆盖一个区域", "North America": "业务主要在北美", "South America": "业务主要在南美", "Europe": "业务主要在欧洲", "Asia Pacific": "业务主要在亚太", "Africa": "业务主要在非洲", "Middle East": "业务主要在中东", "Oceania": "业务主要在大洋洲" };
const fmtCount = (n) => (n >= 10000 ? `${parseFloat((n / 10000).toFixed(1))} 万` : `${n}`);
function buildLayers({ rdap, rdapEvent, ripeData, asnNum, pdb, rdnsHost, l3r, pc, ipApi, isRaw, scamFactors }) {
  const ripePrefix = str(ripeData?.prefix);
  const ripeAsns = Array.isArray(ripeData?.asns) ? ripeData.asns.map(String) : [];
  let mismatch = null;
  if (ripePrefix && str(rdap?.startAddress) && str(rdap?.endAddress) && !prefixWithinRange(ripePrefix, rdap.startAddress, rdap.endAddress)) {
    mismatch = `对外宣告的网段 ${ripePrefix} 不在注册记录的大网段 ${rdap.startAddress} – ${rdap.endAddress} 里面`;
  } else if (asnNum && ripeAsns.length && !ripeAsns.includes(String(asnNum))) {
    mismatch = `运营商对不上：资料里写的是 AS${asnNum}，实际宣告的是 ${ripeAsns.map((a) => "AS" + a).join(" / ")}`;
  }
  // layer 5: consensus across the commercial sources already fetched
  const claims = [];
  const said = (src, text) => `${src} 说是${/^[A-Za-z]/.test(text) ? " " : ""}${text}`;
  const l3t = str(l3r?.type);
  if (l3t) claims.push({ src: "layer3intel", say: said("layer3intel", L3_TYPE[l3t] || l3t), signal: l3t === "residential" || l3t === "isp" ? "resi" : l3t === "hosting" || l3t === "datacenter" || l3t === "isp_proxy" ? "host" : "neutral" });
  // Business is a non-residential claim, not a neutral one: mapping it to
  // neutral once let a layer3 "residential" plus a proxycheck "business"
  // read as consensus. It gets its own side so the mix can conflict.
  if (pc?.type) claims.push({ src: "proxycheck", say: said("proxycheck", PC_TYPE[pc.type]?.label || pc.type), signal: /residential/i.test(pc.type) ? "resi" : /hosting|vpn|proxy/i.test(pc.type) ? "host" : pc.type === "Business" ? "biz" : "neutral" });
  const isType = str(rec(isRaw)?.company?.type) || str(rec(isRaw)?.asn?.type);
  if (isType) claims.push({ src: "ipapi.is", say: said("ipapi.is", IS_TYPE[isType]?.[0] || isType), signal: isType === "hosting" ? "host" : isType === "isp" ? "resi" : isType === "business" ? "biz" : "neutral" });
  if (isRaw?.is_datacenter === true) claims.push({ src: "ipapi.is", say: "ipapi.is 标了机房", signal: "host" });
  if (ipApi) claims.push({ src: "ip-api", say: `ip-api ${ipApi.hosting ? "标了托管" : "没标托管"}`, signal: ipApi.hosting ? "host" : "neutral" });
  if (scamFactors?.server) claims.push({ src: "Scamalytics", say: "Scamalytics 标了机房服务器", signal: "host" });
  const nHost = claims.filter((c) => c.signal === "host").length;
  const nResi = claims.filter((c) => c.signal === "resi").length;
  const nBiz = claims.filter((c) => c.signal === "biz").length;
  const commConflict = nResi > 0 && (nHost > 0 || nBiz > 0);
  const commSignal = !claims.length ? "na" : commConflict ? "conflict" : nHost > 0 && nResi === 0 ? "host" : nResi > 0 && nHost === 0 && nBiz === 0 ? "resi" : "neutral";
  const commClaim = !claims.length ? "商业库无类型数据" : commConflict ? "各家说法不一，无共识" : commSignal === "host" ? "共识偏机房 / 代理类" : commSignal === "resi" ? "共识偏住宅类" : "各家说法不一，无共识";
  const rSig = rdnsSignal(rdnsHost);
  const rdapTypeZh = str(rdap?.type) ? RDAP_TYPE_ZH[str(rdap.type).toUpperCase()] : null;
  const asnOrg = asnNum && ripeAsns.includes(String(asnNum))
    ? str(rec(l3r?.network)?.company) || str(rec(l3r?.network)?.name) : null;
  const pdbParts = [];
  if (pdb?.prefixes4) pdbParts.push(`这家运营商登记了约 ${fmtCount(pdb.prefixes4)}条 IPv4 前缀`);
  if (pdb && PDB_SCOPE_ZH[pdb.scope]) pdbParts.push(PDB_SCOPE_ZH[pdb.scope]);
  const rows = [
    {
      id: "rdap", name: "RDAP 注册", sub: "REGISTRY", signal: rdap ? "neutral" : "na",
      claim: rdap ? `${str(rdap.name) || "未具名网络"}${rdapTypeZh ? " · 注册类型：" + rdapTypeZh : ""}` : "注册库里没有这个 IP 的记录",
      evidence: rdap
        ? (rdap.startAddress && rdap.endAddress
          ? `这个 IP 属于 ${rdap.startAddress} – ${rdap.endAddress} 这个大网段${rdapEvent ? `，${String(rdapEvent.eventDate).slice(0, 4)} 年就注册了` : ""}`
          : "注册库只给了名字，没给网段范围")
        : "注册库里没查到记录",
    },
    {
      id: "bgp", name: "RIPEstat BGP 宣告", sub: "BGP", signal: ripePrefix ? "neutral" : "na",
      claim: ripePrefix ? `对外宣告的网段是 ${ripePrefix}` : "没有宣告数据",
      evidence: ripeAsns.length ? `现在由 ${ripeAsns.map((a) => "AS" + a).join("、")} 对外宣告这个网段${asnOrg ? `（${asnOrg}）` : ""}` : "没查到是谁在宣告这个网段",
    },
    {
      id: "peeringdb", name: "PeeringDB 自报", sub: "PEERINGDB", signal: pdbSignal(pdb?.infoType),
      claim: pdb ? `${pdb.name || "这家运营商"}${PDB_TYPE_ZH[pdb.infoType] ? " · " + PDB_TYPE_ZH[pdb.infoType] : ""}` : "PeeringDB 里没登记这家运营商",
      evidence: pdb ? (pdbParts.length ? pdbParts.join("，") + (pdb.prefixes4 >= 10000 ? "，是个大运营商" : "") : "只登记了基本信息，没给前缀数和覆盖范围") : "PeeringDB 里查不到这家运营商的登记",
    },
    {
      id: "rdns", name: "rDNS 反解", sub: "DNS", signal: rSig,
      claim: rdnsHost ? `反向域名是 ${rdnsHost}` : "没有反向域名",
      evidence: !rdnsHost ? "这个 IP 没有反向域名记录" : rSig === "resi" ? "域名里带住宅宽带常见的字样（cpe、pool、dyn 这类）" : rSig === "host" ? "域名里带服务器常见的字样（vps、server、hosting 这类）" : "光看域名看不出是住宅还是服务器",
    },
    {
      id: "commercial", name: "商业库共识", sub: "CONSENSUS", signal: commSignal,
      claim: commClaim,
      evidence: claims.length ? claims.map((c) => c.say).join(" · ") : "没有商业库给出类型判断",
    },
  ];
  const verdict = fiveLayerVerdict(rows, mismatch);
  for (const r of rows) r.conflict = verdict.conflicts.includes(r.id);
  return { conclusion: { label: verdict.label, tone: verdict.tone, reasons: verdict.reasons }, rows };
}

// ---------- multi-source risk factors ----------
// One row per concept; every source that judges the concept is cited on
// the row. A row exists only when at least one source returned data for
// it. Yes/no merges take "是" when any citing source says yes.
const PC_TYPE = {
  Residential: { label: "住宅", tone: "green", sentence: "住宅网络" },
  Business: { label: "企业网", tone: "amber", sentence: "企业网络" },
  Hosting: { label: "机房", tone: "red", sentence: "机房网络" },
  VPN: { label: "VPN", tone: "red", sentence: "VPN 网络" },
  Proxy: { label: "代理", tone: "red", sentence: "代理网络" },
};
function buildFactors({ scamFactors, pc, ipApi, isRaw, l3Flags, l3Type }) {
  const isF = (k) => (isRaw && typeof isRaw[k] === "boolean" ? isRaw[k] : null);
  const l3F = (k) => (l3Flags && typeof l3Flags[k] === "boolean" ? l3Flags[k] : null);
  const rows = [];
  const yn = (label, bad, parts) => {
    const have = parts.filter((p) => p.v !== null && p.v !== undefined);
    if (!have.length) return;
    const hit = have.some((p) => p.v);
    rows.push({ label, value: hit ? "是" : "否", hit, bad, sources: have.map((p) => p.src) });
  };
  yn("服务器 / 机房托管", true, [
    { src: "Scamalytics", v: scamFactors ? scamFactors.server : null },
    { src: "ip-api", v: ipApi ? !!ipApi.hosting : null },
    { src: "ipapi.is", v: isF("is_datacenter") },
    { src: "layer3intel", v: l3F("hosting") },
  ]);
  yn("代理", true, [
    { src: "proxycheck", v: pc ? pc.proxy === "yes" : null },
    { src: "ip-api", v: ipApi ? !!ipApi.proxy : null },
    { src: "ipapi.is", v: isF("is_proxy") },
    { src: "layer3intel", v: l3F("proxy") },
  ]);
  yn("公共代理", true, [{ src: "Scamalytics", v: scamFactors ? scamFactors.publicProxy : null }]);
  yn("Web 代理", true, [{ src: "Scamalytics", v: scamFactors ? scamFactors.webProxy : null }]);
  yn("VPN / 匿名服务", true, [
    { src: "Scamalytics", v: scamFactors ? scamFactors.vpn : null },
    { src: "ipapi.is", v: isF("is_vpn") },
    { src: "layer3intel", v: l3F("anonymizer") ?? l3F("vpn") },
  ]);
  yn("Tor 出口", true, [
    { src: "Scamalytics", v: scamFactors ? scamFactors.tor : null },
    { src: "ipapi.is", v: isF("is_tor") },
  ]);
  yn("住宅代理", true, [{ src: "Scamalytics", v: scamFactors ? scamFactors.resProxy : null }]);
  yn("滥用记录", true, [{ src: "ipapi.is", v: isF("is_abuser") }]);
  yn("爬虫 / 机器人", false, [
    { src: "Scamalytics", v: scamFactors ? scamFactors.robot : null },
    { src: "ipapi.is", v: isF("is_crawler") },
  ]);
  yn("移动网络", false, [
    { src: "ip-api", v: ipApi ? !!ipApi.mobile : null },
    { src: "ipapi.is", v: isF("is_mobile") },
  ]);
  // value row: the network type in plain words, from whoever names one
  const typeParts = [];
  if (l3Type && L3_TYPE[l3Type]) typeParts.push({ src: "layer3intel", v: L3_TYPE[l3Type] });
  if (pc?.type && PC_TYPE[pc.type]) typeParts.push({ src: "proxycheck", v: PC_TYPE[pc.type].sentence });
  if (typeParts.length) rows.push({ label: "网络类型", value: typeParts[0].v, hit: null, bad: false, sources: typeParts.map((p) => p.src) });
  return rows;
}

// ---------- plain-language source summaries ----------
const levelWord = (s) => (s <= 25 ? "很低" : s <= 50 ? "中等" : s <= 75 ? "偏高" : "很高");
const levelChip = (s) => (s <= 25 ? { label: "低风险", tone: "green" } : s <= 50 ? { label: "中风险", tone: "amber" } : { label: "高风险", tone: "red" });
const SCAM_LEVEL_ZH = { "Very Low": "很低", Low: "低", Medium: "中等", High: "高", "Very High": "很高" };
const IS_TYPE = { isp: ["网络运营商", "green"], hosting: ["机房托管商", "red"], business: ["企业", "amber"], education: ["教育机构", "grey"], government: ["政府机构", "grey"], banking: ["金融机构", "grey"] };
// CleanTalk reports country names in English; translate the common ones
const COUNTRY_ZH = { US: "美国", CN: "中国", JP: "日本", GB: "英国", DE: "德国", FR: "法国", SG: "新加坡", HK: "香港", TW: "台湾", KR: "韩国", AU: "澳大利亚", CA: "加拿大", NL: "荷兰", RU: "俄罗斯", IN: "印度", BR: "巴西", IT: "意大利", ES: "西班牙", SE: "瑞典", CH: "瑞士", PL: "波兰", TR: "土耳其", TH: "泰国", VN: "越南", MY: "马来西亚", ID: "印尼", PH: "菲律宾", MX: "墨西哥", AR: "阿根廷", ZA: "南非", EG: "埃及", UA: "乌克兰", IE: "爱尔兰", AT: "奥地利", BE: "比利时", DK: "丹麦", FI: "芬兰", NO: "挪威", PT: "葡萄牙", CZ: "捷克", RO: "罗马尼亚", HU: "匈牙利", GR: "希腊", IL: "以色列", AE: "阿联酋", SA: "沙特阿拉伯", NZ: "新西兰" };
const l3TypeTone = (t) => (t === "residential" || t === "isp" ? "green" : t === "hosting" || t === "datacenter" || t === "isp_proxy" ? "red" : t ? "amber" : "grey");

// layer3 raw codes → Chinese for the right column: exact map first, then a
// known-token fallback so the common vocabulary never ships as a raw code.
const RPKI_ZH = { valid: "有效", invalid: "无效", "not-found": "未登记" };
const rpkiZh = (v) => (v ? RPKI_ZH[v] || v : v);
const L3_CODE_ZH = {
  isp_proxy: "ISP 代理", datacenter_proxy: "机房代理", residential_proxy: "住宅代理",
  vpn: "VPN", tor: "Tor 出口", anonymous: "匿名服务", anonymizer: "匿名服务",
  proxy_network: "代理网络", transit: "中转网络", residential_network: "住宅网络",
  datacenter_network: "机房网络", business_network: "企业网络", mobile_network: "移动网络",
};
const L3_PART_ZH = { isp: "ISP", proxy: "代理", datacenter: "机房", residential: "住宅", vpn: "VPN", tor: "Tor", anonymous: "匿名", anonymizer: "匿名", hosting: "托管", network: "网络", transit: "中转", business: "企业", mobile: "移动", relay: "中继", crawler: "爬虫", exit: "出口" };
function l3CodeZh(code) {
  if (!code) return code;
  if (L3_CODE_ZH[code]) return L3_CODE_ZH[code];
  return code.split("_").map((p) => L3_PART_ZH[p] || p).join("");
}
const L3_FLAG_ZH = { anonymizer: "匿名", proxy: "代理", hosting: "托管", vpn: "VPN", tor: "Tor", relay: "中继", datacenter: "机房", residential: "住宅", business: "企业", crawler: "爬虫" };
function flagsZh(flags) {
  if (!flags) return flags;
  const out = {};
  for (const [k, v] of Object.entries(flags)) out[L3_FLAG_ZH[k] || l3CodeZh(k)] = v;
  return out;
}

// ---------- verdicts ----------
const L3_TYPE = {
  residential: "住宅宽带", isp: "住宅宽带", business: "商业宽带",
  hosting: "机房托管", datacenter: "机房托管", isp_proxy: "ISP 代理",
  mobile: "移动网络", education: "教育网", government: "政府机构", unknown: "未知",
};
// Operator-nature signals from every source that names one. A residential
// claim never stands alone: layer3 once labelled a datacenter range
// 住宅宽带 while Scamalytics had its server flag set and proxycheck said
// 企业网 — so any non-residential signal vetoes a 真家宽 conclusion.
function natureSignals(l3, pc, ipApi, { pdb, isRaw, scamFactors } = {}) {
  const sig = [];
  const t = str(l3?.type);
  if (t === "residential" || t === "isp") sig.push({ kind: "resi", text: "layer3intel 说是住宅宽带" });
  else if (t === "hosting" || t === "datacenter") sig.push({ kind: "host", text: "layer3intel 说是机房托管" });
  else if (t === "isp_proxy") sig.push({ kind: "proxy", text: "layer3intel 说是 ISP 代理" });
  else if (t === "business") sig.push({ kind: "biz", text: "layer3intel 说是商业宽带" });
  if (rec(l3?.flags)?.hosting) sig.push({ kind: "host", text: "layer3intel 自己的标记带机房托管" });
  if (pc?.type === "Residential") sig.push({ kind: "resi", text: "proxycheck 说是住宅" });
  else if (pc?.type === "Hosting") sig.push({ kind: "host", text: "proxycheck 说是机房" });
  else if (pc?.type === "Business") sig.push({ kind: "biz", text: "proxycheck 说是企业网" });
  else if (pc?.type === "VPN" || pc?.type === "Proxy") sig.push({ kind: "proxy", text: `proxycheck 说是${PC_TYPE[pc.type].label}` });
  if (ipApi?.hosting) sig.push({ kind: "host", text: "ip-api 标了机房托管" });
  if (ipApi?.proxy) sig.push({ kind: "proxy", text: "ip-api 标了代理" });
  const isType = str(rec(isRaw)?.company?.type) || str(rec(isRaw)?.asn?.type);
  if (isType === "hosting") sig.push({ kind: "host", text: "ipapi.is 说运营方是机房托管商" });
  else if (isType === "business") sig.push({ kind: "biz", text: "ipapi.is 说运营方是企业" });
  else if (isType === "isp") sig.push({ kind: "resi", text: "ipapi.is 说运营方是网络运营商" });
  if (isRaw?.is_datacenter === true) sig.push({ kind: "host", text: "ipapi.is 标了机房" });
  const pdbKind = pdbSignal(pdb?.infoType);
  if (pdbKind === "host") sig.push({ kind: "host", text: `PeeringDB 里运营商自报${PDB_TYPE_ZH[pdb.infoType] || "机房类网络"}` });
  else if (pdbKind === "resi") sig.push({ kind: "resi", text: "PeeringDB 里运营商自报宽带运营商" });
  else if (pdb?.infoType === "Enterprise") sig.push({ kind: "biz", text: "PeeringDB 里运营商自报企业" });
  if (scamFactors?.server) sig.push({ kind: "host", text: "Scamalytics 标了机房服务器" });
  return sig;
}
function residentialVerdict(l3, pc, ipApi, extra = {}) {
  const t = str(l3?.type);
  const ev = [];
  if (t) ev.push(`layer3intel 类型：${L3_TYPE[t] || t}`);
  if (pc?.type) ev.push(`proxycheck 类型：${PC_TYPE[pc.type]?.label || pc.type}`);
  if (ipApi) ev.push(`ip-api：${ipApi.hosting ? "标了托管" : "没标托管"}${ipApi.proxy ? "、标了代理" : ""}`);
  const isType = str(rec(extra.isRaw)?.company?.type) || str(rec(extra.isRaw)?.asn?.type);
  if (isType) ev.push(`ipapi.is 类型：${IS_TYPE[isType]?.[0] || isType}`);
  if (extra.pdb?.infoType && PDB_TYPE_ZH[extra.pdb.infoType]) ev.push(`PeeringDB 自报：${PDB_TYPE_ZH[extra.pdb.infoType]}`);
  if (extra.scamFactors?.server) ev.push("Scamalytics：标了机房服务器");
  // A residential claim stands only when no other source disagrees.
  const resiClaim = (who) => {
    const anti = natureSignals(l3, pc, ipApi, extra).filter((s) => s.kind !== "resi");
    if (!anti.length) return { label: "真家宽", tone: "green", evidence: ev };
    ev.push(`说法对不上：${who}，但${anti.map((s) => s.text).join("、")}，先不按真家宽算`);
    return anti.some((s) => s.kind === "host")
      ? { label: "家宽存疑 · 偏机房", tone: "red", evidence: ev }
      : { label: "家宽存疑", tone: "amber", evidence: ev };
  };
  if (t === "residential" || t === "isp") return resiClaim("layer3intel 说是住宅宽带");
  if (t === "isp_proxy") return { label: "ISP 代理 · 伪家宽", tone: "red", evidence: ev };
  if (t === "hosting" || t === "datacenter") return { label: "机房托管", tone: "red", evidence: ev };
  if (t === "business") return { label: "商业宽带", tone: "amber", evidence: ev };
  if (t === "mobile") return { label: "移动网络", tone: "amber", evidence: ev };
  if (pc?.type === "Residential") return resiClaim("proxycheck 说是住宅");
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
  const ptrName = ptrNameFor(ip, parsed.v4);
  const usePc = quotaOk("proxycheck"), useScam = quotaOk("scamalytics"), useIs = quotaOk("ipapiIs");
  const [l3, scamHtml, pcRaw, ipApiRaw, isRaw, ctRaw, rdapRaw, ripeRaw, rdnsHost] = await Promise.all([
    fetchJson(`https://api.layer3intel.com/open/${enc}`),
    useScam ? fetchText(`https://scamalytics.com/ip/${enc}`) : null,
    usePc ? fetchJson(`https://proxycheck.io/v2/${enc}?vpn=1&asn=1&risk=1`) : null,
    quotaOk("ipapi") ? fetchJson(`http://ip-api.com/json/${enc}?fields=status,country,regionName,city,isp,org,as,proxy,hosting,mobile,query`) : null,
    useIs ? fetchJson(`https://api.ipapi.is/?q=${enc}`) : null,
    fetchJson(`https://api.cleantalk.org/?method_name=ip_info&ip=${enc}`),
    fetchJson(`https://rdap.db.ripe.net/ip/${enc}`).then((v) => v ?? fetchJson(`https://rdap.arin.net/registry/ip/${enc}`)),
    fetchJson(`https://stat.ripe.net/data/network-info/data.json?resource=${enc}`),
    ptrName ? fetchPtr(ptrName) : null,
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
  const blacklistHits = scamText ? scamLists.filter((l) => l.hit).length : null;

  const rdap = rec(rdapRaw);
  const rdapEvent = Array.isArray(rdap?.events) ? rdap.events.find((e) => e?.eventAction === "registration") : null;
  const ripeData = rec(rec(ripeRaw)?.data);
  const ct = rec(rec(ctRaw)?.data)?.[ip];

  // ---- basic fields, shared by the geo card and the 基础信息 panel ----
  const gCountry = str(l3Loc?.country) || str(ipApi?.country) || str(ct?.country_code);
  const gRegion = str(l3Loc?.region) || str(ipApi?.regionName);
  const gCity = str(l3Loc?.city) || str(ipApi?.city);
  const gTimezone = str(l3Loc?.timezone);
  const gOrg = str(l3Net?.company) || str(l3Net?.name) || str(ipApi?.org) || str(isRaw?.company?.name);
  const gAsn = l3Net?.asn ? `AS${l3Net.asn}` : str(ipApi?.as)?.split(" ")[0] || (Array.isArray(ripeData?.asns) && ripeData.asns[0] ? `AS${ripeData.asns[0]}` : null);
  const gPrefix = str(l3Net?.prefix) || str(ripeData?.prefix);
  const gRegistered = rdapEvent ? String(rdapEvent.eventDate).slice(0, 10) : str(l3Net?.registered);

  // ---- five-layer cross-check: PeeringDB needs the ASN first (phase 2) ----
  const asnNum = num(l3Net?.asn)
    || (str(ipApi?.as) ? Number(String(ipApi.as).split(" ")[0].replace(/^AS/i, "")) || null : null)
    || (Array.isArray(ripeData?.asns) && ripeData.asns[0] ? Number(ripeData.asns[0]) || null : null);
  const pdbRaw = asnNum ? await fetchJson(`https://www.peeringdb.com/api/net?asn=${asnNum}`) : null;
  const pdbList = Array.isArray(pdbRaw?.data) ? pdbRaw.data : [];
  const pdbRec = pdbList.find((n) => n && str(n.info_type) && n.info_type !== "Not Disclosed") || pdbList[0] || null;
  const pdb = pdbRec ? { name: str(pdbRec.name), infoType: str(pdbRec.info_type), prefixes4: num(pdbRec.info_prefixes4), scope: str(pdbRec.info_scope) } : null;
  // The verdict waits for PeeringDB: it cross-checks every nature signal.
  const verdict = residentialVerdict(l3r, pc, ipApi, { pdb, isRaw, scamFactors });
  const layers = buildLayers({ rdap, rdapEvent, ripeData, asnNum, pdb, rdnsHost, l3r, pc, ipApi, isRaw, scamFactors });

  // ---- plain-language per-source summaries (chip + one sentence) ----
  const l3Score = num(l3Risk?.score);
  const l3TypeZh = l3r ? L3_TYPE[str(l3r.type)] || str(l3r.type) : null;
  const pcT = pc?.type ? PC_TYPE[pc.type] : null;
  // ipapi.is returns company as an object on some egresses, a bare string on others
  const isComp = rec(isRaw?.company);
  const isCompName = str(isRaw?.company) || str(isComp?.name);
  const isTypeZh = isComp?.type ? IS_TYPE[isComp.type] : null;
  const rdapYear = rdapEvent ? String(rdapEvent.eventDate).slice(0, 4) : null;

  const body = JSON.stringify({
    ip,
    queriedAt: new Date().toISOString(),
    degraded: !(l3r && scamScore !== null && pc),
    scores: { purity, risk, lowShare },
    factors: buildFactors({ scamFactors, pc, ipApi, isRaw, l3Flags, l3Type: str(l3r?.type) }),
    residential: verdict,
    scenes: scenes(verdict, risk, l3Flags),
    blacklist: { hits: blacklistHits, lists: scamLists },
    geo: {
      country: gCountry,
      region: gRegion,
      city: gCity,
      timezone: gTimezone,
      org: gOrg,
      asn: gAsn,
      prefix: gPrefix,
      hostname: str(isRaw?.hostname),
    },
    layers,
    basic: {
      ip, country: gCountry, region: gRegion, city: gCity, timezone: gTimezone,
      org: gOrg, asn: gAsn, prefix: gPrefix,
      hostname: str(isRaw?.hostname), rdns: rdnsHost,
      registered: gRegistered, rpki: rpkiZh(str(l3Net?.rpki)),
    },
    sources: [
      { id: "layer3", name: "layer3intel", ok: !!l3r, score: l3Score, group: "risk",
        chip: l3Score !== null ? levelChip(l3Score) : l3TypeZh ? { label: l3TypeZh, tone: l3TypeTone(str(l3r.type)) } : { label: "无评分", tone: "grey" },
        say: l3r ? [l3Score !== null ? `风险分 ${l3Score}，${levelWord(l3Score)}` : null, l3TypeZh ? `它把这个 IP 归为「${l3TypeZh}」` : null].filter(Boolean).join("；") || "只返回了基础信息" : null },
      { id: "scam", name: "Scamalytics", ok: scamScore !== null, score: scamScore, group: "risk",
        chip: scamScore !== null ? levelChip(scamScore) : { label: "无评分", tone: "grey" },
        say: scamScore !== null ? `欺诈风险 ${scamScore} 分，${SCAM_LEVEL_ZH[scamLevel] || levelWord(scamScore)}` : null },
      { id: "proxycheck", name: "proxycheck", ok: !!pc, score: num(pc?.risk), group: "risk",
        chip: pcT ? { label: pcT.label, tone: pcT.tone } : (num(pc?.risk) !== null ? levelChip(pc.risk) : { label: "无数据", tone: "grey" }),
        say: pc ? [num(pc.risk) !== null ? `风险分 ${pc.risk}` : null, pcT ? `认为这是${pcT.sentence}` : null, pc.proxy === "yes" ? "并标记为代理" : "没标代理"].filter(Boolean).join("，") : null },
      { id: "ipapi", name: "ip-api", ok: !!ipApi, score: null, group: "type",
        chip: ipApi ? (ipApi.hosting ? { label: "机房", tone: "red" } : ipApi.proxy ? { label: "代理", tone: "red" } : ipApi.mobile ? { label: "移动网络", tone: "amber" } : { label: "普通网络", tone: "grey" }) : { label: "无数据", tone: "grey" },
        say: ipApi ? [ipApi.hosting ? "标记为机房托管" : "没标机房托管", ipApi.proxy ? "标记为代理" : "没标代理", ipApi.mobile ? "属于移动网络" : null].filter(Boolean).join("，") : null },
      { id: "ipapiis", name: "ipapi.is", ok: !!(isCompName || isComp), score: null, group: "type",
        chip: isTypeZh ? { label: isTypeZh[0], tone: isTypeZh[1] } : { label: "运营方", tone: "grey" },
        say: isCompName ? `登记的运营方是 ${isCompName}${isTypeZh ? `，类型是${isTypeZh[0]}` : ""}` : isComp ? "未给出运营方名称与类型" : null },
      { id: "cleantalk", name: "CleanTalk", ok: !!ct, score: null, group: "type",
        chip: { label: "归属校验", tone: "grey" },
        say: ct ? `归属地校验：它说这个 IP 在${COUNTRY_ZH[str(ct.country_code)] || str(ct.country_name) || str(ct.country_code) || "未知地区"}` : null },
      { id: "rdap", name: "RDAP", ok: !!rdap, score: null, group: "reg",
        chip: { label: "注册信息", tone: "grey" },
        say: rdap ? `注册信息：${str(rdap.name) || "未具名网络"}${rdapYear ? `，${rdapYear} 年注册${Number(rdapYear) <= 2005 ? "的老网段" : ""}` : ""}${str(rdap.country) ? `，注册国家 ${str(rdap.country)}` : ""}` : null },
      { id: "ripe", name: "RIPEstat", ok: !!ripeData, score: null, group: "reg",
        chip: { label: "BGP 宣告", tone: "grey" },
        say: ripeData?.prefix ? `这个 IP 所在的宣告网段是 ${ripeData.prefix}${Array.isArray(ripeData.asns) && ripeData.asns.length ? `，由 ${ripeData.asns.map((a) => "AS" + a).join("、")} 宣告` : ""}` : null },
    ],
    layer3: l3r ? {
      type: str(l3r.type), riskReasons: Array.isArray(l3Risk?.reasons) ? l3Risk.reasons.map((r) => l3CodeZh(String(r))) : [],
      flags: flagsZh(l3Flags), networkType: l3CodeZh(str(l3Net?.type)), rpki: rpkiZh(str(l3Net?.rpki)),
      registered: str(l3Net?.registered), exits24: num(rec(l3r.proxy_map)?.exits_24),
    } : null,
  });
  cache.set(ip, { at: Date.now(), body });
  res.setHeader("Cache-Control", "public, s-maxage=86400, stale-while-revalidate=604800");
  return res.end(body);
};

// exposed for the offline self-check only; the handler above is the export
module.exports.fiveLayerVerdict = fiveLayerVerdict;
module.exports.rdnsSignal = rdnsSignal;
module.exports.prefixWithinRange = prefixWithinRange;
