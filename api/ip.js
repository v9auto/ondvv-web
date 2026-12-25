/* ============================================================
   ondvv  /api/ip   —— 零依赖 Node Serverless Function  v3.7.7
   v3.7.7 变更（Bage Cloud 误判纯正家宽修复）：proxycheck type 分类
   （Hosting/Business/Residential/Wireless 等）部分复权进家族计票，
   proxy/vpn/tor 标记与风险分仍为参考源不计票；运营商/登记主体名含
   cloud/hosting/datacenter/server/vps/dedicated 独立词给 hosting 弱
   信号（residential confirmed 降 contested、扣 10 分，已有 hosting
   家族证据不重复扣）；各源 ASN 不一致加 asn-mismatch 旗标不改判定。
   v3.7.6 变更（原生时有时无根治）：实测 rdap.org 跳转服务限流（20 次
   7 次 429 + 1 次超时），重试同端点仍撞限流；改 IANA bootstrap 映射
   直连对应 RIR（ARIN 直连 20/20、中位 211ms），rdap.org 降为末位兜底；
   三试退避，429/5xx/403/406/超时/非 JSON/空记录都重试；登记结果内存
   缓存 7 天，RDAP 全败时用旧值并标 stale，不让原生徽标闪烁。前端：
   原生待核时 4 秒后静默重查一次，只补原生徽标。
   v3.7.5 变更（外部批评四条全修）：双标签收紧——「代理转售」只认 residential-proxy 主张（≥2 家族），单源降「疑似转售」，普通 proxy 只挂弱标签「代理信号」，且代理主张未反映进定级时纯净度固定扣分（消除 85 分+转售徽标矛盾）；多起源 RPKI 聚合四值 valid/invalid/partial（valid+invalid 并存，非法起源不再被 valid 掩盖）/unknown-partial（invalid+查询失败不冒充全 invalid）；PeeringDB 选记录严格排序 ok > status 缺失 > 非 ok。前端：L1 登记国与落点国对质相符才「一致」，L2 引入 RPKI（invalid/partial 有分歧）。
   v3.7.4 变更（分层样本测试两项）：mobile 与代理转售并存时双标签呈现（attribute.tags / secondaryAttribute，不再二选一埋掉 mobile）；Scamalytics 单源旧住宅代理记录（>14 天、无其他家族印证）纯净度扣分按年龄衰减（14–30 天半扣、31–90 天四分之一扣、>90 天近零），有印证不衰减，level 仍如实 contested。
   v3.7.3 变更（外部批评五条全修）：RDAP label 只认国家名整名映射、两字母代码过 ISO 白名单（防 CA 州代码误判加拿大）；AbuseIPDB 未来/无效举报日期不计近期、类别不入集；ASN 确定性选取（RIPEstat 优先、固定回退序，不再竞速），多起源逐个查 RPKI（任一 valid 即 valid、全部 invalid 才 invalid，origins 明细入字段）；Scamalytics 日期字段存在但无效/未来降为 info 不当当前证据；PeeringDB 按 asn 精确匹配+status=ok 选记录，ISP/cable/dsl 自报降 grade C 弱旁证且不进 registry 家族票（运营方类型不证明本 IP 住宅）。
   v3.7.2 变更（原生判定稳定性）：结果缓存键加入 apiVersion，旧版缓存
   （含修复前 registration.country=null 的响应）自然失效，版本升级自动换键；
   RDAP 超时/网络错误/5xx/429 时重试一次（首试 4s、重试 4s，404 无记录
   不重试），仍失败保持待核不猜；RDAP 失败或 degraded 的响应不进内存
   缓存且 cache-control 降为 no-store，防「原生待核」被缓存粘住 5 分钟。
   v3.7.1 变更：ARIN RDAP 无顶层 country，登记国改从登记主体 entity 的
   vCard adr（组件 country 位 / label 末行国家名）提取，countrySource 标
   rdap-entity-address；修复美国段 IP 原生判定永远待核。同版源精简：
   删除 IPinfo / ip.sb / RIPEstat AS 概览 / AlienVault OTX 四个重复或
   无判定价值的源，清 sources 里失败源重复登记（RDAP / PeeringDB 各两份），
   coverage 改为真实源数；地理家族 ipwho-ipsb 改 ipwho 单源。
   v3.7 变更（P1，累积在 v36 目录未部署）：Shodan InternetDB 部署指纹源；
   RDAP name/remarks 语义（地址池命名→住宅池证据、托管命名→hosting）；
   类型存疑时条件查 RIPEstat routing-history，近期换起源出旗标不改判定；
   Scamalytics residential_proxy_DBI 带日期记录（Premium 字段，placeholder
   防御）；AbuseIPDB verbose 类别/时间衰减（旧单次举报不判恶意）。
   v3.6 变更（P0，借鉴 IP-Checkup 盲测，见 ../optimization-checklist-from-ip-checkup-2026-12-23.md）：
   新增 Layer3 Intel 开放接口（免费无密钥，专项 ISP Proxy 情报，新家族 layer3）：
   type=isp_proxy 为强正向证据进 residential-proxy 计票并压过组织标签；
   type=residential 只作弱旁证不进计票（vmiss 被其误标 residential 的教训）；
   risk 分不进风险聚合（reasons 只有 isp_proxy 时是属性分，防纯净度重复扣分）；
   proxy_map 只作同段背景。裁决：Layer3 isp_proxy 专项识别可翻转组织标签的
   residential 多数票（反方仍列明、定级 contested 不冒充 confirmed）；
   IP2Location usage_type=DCH 本身补为 hosting 证据，as_usage_type 分开读。
   v3.5 变更（平台门禁，详见 v35/DESIGN-V35-BACKEND.md）：consensus 新增
   第 10 节 gates —— 纯增量字段，只读共识层已算好的 attribute / purity /
   risk.aggregate / blacklist / listHits / geo.country / confidence，
   按「属性基底 → 风险 / 纯净度 / 黑名单 / 名录下限 → 地区名单（核对
   2026-12-05，与前端 REGION 表逐字镜像）→ 争议 / 低置信 / 国家分歧
   上限」合成 15 个平台（7 AI + 8 流媒体）的风控风险推断（low / mid /
   high / unknown），每条结论带可核查的中文理由（注明输入值）。门禁是
   先验推断、不是可用性承诺：没有任何实时流量测量输入，实测模式
   （/api/probe）的结果在前端优先于本门禁展示。attribute / purity 与
   其余全部字段逐字节不变（tests/byte-identical.js 回归证明）；
   consensus.version 维持 '1.3'（沿 purity 先例，纯增量不升版）。
   v3.3.1 热修（详见 v33/DESIGN-V33.md 第五节）：VPN 厂商官方中继名单
   命中（listHits.vpnProvider）升为与 Tor 名单同级的名单事实特例 ——
   厂商自证单独确认 vpn，hosting 竞争证据进 opposing 列明。修 v3.3
   线上回归：proxycheck 降级收回其 vpn 家族票后，Mullvad 中继
   45.134.140.130 被计票判 hosting/confirmed（名录家族的 vpn 候选被
   同家族的机房段候选静默吞掉）。X4BNet vpnRange 单独命中不适用特例。
   v3.3 变更（探针抽查，详见 v33/DESIGN-V33.md）：地理无家族级分歧时，
   除仲裁外再加一道轻量 Globalping 抽查（本地探针 + 两个远端观察点，
   一次测量、预算 ≤6 秒、仅显式 ?ip= 查询）：数据库一致也可能是集体
   过时，探针用物理延迟抽查共识城市的大方向；结果进
   consensus.geo.probeCheck（consistent / inconsistent / anycast），
   不一致时另在 consensus.facts.flags 追加 warning 旗标。抽查与仲裁
   互斥（同一次查询最多一次 Globalping 测量），且永不改写地理投票值。
   仲裁触发口径随之收紧为「家族级分歧」（agreement < 1）：同家族内部的
   字符串异写（如 New York / New York City 同城异写）不是家族间分歧，归抽查处理；?deep=1 仍可放宽到原始分歧。
   v3.2 变更（五层准确性升级，详见 v32/DESIGN-5LAYER.md）：
   L1 一手事实进共识：RPKI 校验状态、RDAP 登记国、PeeringDB 类型、BGP 起源 AS
      组成 registration/routing 家族参与计票；登记国 vs 定位国不一致、
      RPKI invalid 等以 flags 形式进 consensus.facts，不再只是躺在 sources 里。
   L2 物理测量仲裁：地理城市 / 国家出现分歧时，用 Globalping 全球探针做
      ping 延迟仲裁（光速上限是物理事实，数据库嘴仗到此为止）；结果进
      consensus.geo.arbitration，不覆盖投票值。?deep=1 可放宽触发门槛。
   L3 公开名录对质：Tor 官方出口名单 / X4BNet 机房与 VPN 段 / Mullvad 官方
      中继名单 —— 命中是「在不在名单里」的事实，不是模型评分，作为独立
      家族（lists）进共识；Tor 名单命中单独即可确认 tor，VPN 厂商官方
      中继名单命中单独即可确认 vpn（v3.3.1 起，同为名单事实特例）。
      名单 1 小时缓存。
      firehol 已评估并弃用：level1 混有 bogon 段与滥用源，语义不是属性证据。
   L4 实测探针模式：独立模块 v32/probe.js（不接进本 handler，部署另议）。
   L5 标尺回归：v32/tests/calibration-runner.js，28 个已知真相 IP 常态化回归。
   v3.1 变更（详见同目录 CHANGES.md）：新增后端共识层 consensus ——
   属性按独立来源家族计票（单源最高 suspected，杜绝单源翻案）、
   地理逐字段投票（不再先到先得）、风险按 IP 级 / ASN 级 / 众包分组聚合、
   黑名单列明查过与未查、置信度与分数分离、PTR（含无 PTR）作弱旁证；
   并修复 IPv6 PTR 名生成 bug、ip-api 先试 https。旧字段形状全部不变。
   目标：只取可核实的字段，把「是哪一类网络」与「有没有风险」分开取证，
        并输出归一化证据（evidence/votes/facts/coverage），由前端算分。
   兼容：仍然输出 factors / sources(say) / blacklist / geo / basic，
        只把前端换成旧版也不会坏。
   无密钥来源（默认启用）：proxycheck.io、ip-api、ipapi.is、ipwho.is、
        RDAP（RIR 注册库）、RIPEstat（BGP / RPKI / 路由历史）、PeeringDB、StopForumSpam、rDNS(DoH)、Layer3 Intel、Shodan InternetDB、公开名录对质
   需密钥来源（配置环境变量才启用，未配置自动跳过并在 notes 说明）：
        ipregistry、AbuseIPDB、IPQualityScore、IP2Location.io、Scamalytics、GreyNoise
   IPv4 / IPv6 均支持。
   ============================================================ */

const UA = 'ondvv-ipcheck/3.7.7 (+https://ondvv.com)';
const V = '3.7.7';

/* ---------------- 同一 IP · 5 分钟结果缓存 ----------------
   第三方免费源（proxycheck.io / ip-api / ipapi.is …）对短时间内的重复请求会回 429，
   同一个 IP 连查两次就可能少几张票、分数与结论跟着跳。这里把「查干净」的完整响应
   在热实例内存里留 5 分钟，并给 CDN 一个 s-maxage=300 的公共缓存头。
   只有显式 ?ip= 的查询才缓存；不带 ?ip=（按请求方 X-Forwarded-For 自检）一律 no-store。
   缓存键含 apiVersion（见 handler 的 cacheKey）：发版后旧键自然失效，
   不会把上一版的结论（例如原生修复前的 country=null）继续喂给新版。 */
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
  /* IPv6 PTR：先把地址展开成完整的 8 组，再拼成 32 个 nibble 后「整体」逆序。
     v3.0 的写法是先逆 hextet 序、再逆整个字符串，等于每组内部 nibble 逆序、
     组间却没逆 —— 生成的是错名，查到的永远是别人的记录或空结果。
     例：2001:db8::1 → 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa */
  const parts = ip.split('::');
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts[1] ? parts[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  const full = head.concat(Array(Math.max(0, fill)).fill('0'), tail);
  const nibbles = full.map(h => h.padStart(4, '0')).join('');
  return nibbles.split('').reverse().join('.') + '.ip6.arpa';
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
  if (/mobile|cellular|wireless/i.test(type)) ev.push({ k: 'mobile', txt: 'type=' + type + '，属于移动 / 无线网络', grade: 'C' });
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
  /* 免费版官方只保证 http（https 是 Pro 功能）：先用短超时试 https，
     拿到就走加密；被拒 / 超时立刻回退 http，不让一个源拖慢整轮。 */
  let d = await getJSON('https://ip-api.com/json/' + encodeURIComponent(ip) + '?fields=' + f, 4000).catch(() => null);
  if (!d || d.status !== 'success') {
    d = await getJSON('http://ip-api.com/json/' + encodeURIComponent(ip) + '?fields=' + f, 7000);
  }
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

/* RDAP 的注册国可能不在顶层 country 上：ARIN 顶层根本没有 country 字段，
   登记国只写在登记主体 entity 的 vCard adr 里——组件数组常全空、国家名
   只在 adr 的 label 参数末行（如 "…\nUnited States"，v3.7.1 实测补提取，
   否则美国段 IP 的原生判定永远待核）。这里只读 RIR 登记数据本身，
   不拿 ISP 名称或地理定位去猜；映射不到保持 null。 */
const RDAP_COUNTRY_NAMES = {
  'united states': 'US', 'united states of america': 'US', 'usa': 'US', 'u.s.a.': 'US', 'u.s.': 'US',
  'canada': 'CA', 'mexico': 'MX', 'brazil': 'BR', 'argentina': 'AR', 'chile': 'CL', 'colombia': 'CO', 'peru': 'PE',
  'china': 'CN', 'hong kong': 'HK', 'taiwan': 'TW', 'japan': 'JP', 'korea': 'KR', 'south korea': 'KR',
  'republic of korea': 'KR', 'singapore': 'SG', 'india': 'IN', 'indonesia': 'ID', 'malaysia': 'MY',
  'thailand': 'TH', 'vietnam': 'VN', 'viet nam': 'VN', 'philippines': 'PH', 'australia': 'AU',
  'new zealand': 'NZ', 'united kingdom': 'GB', 'great britain': 'GB', 'england': 'GB', 'ireland': 'IE',
  'germany': 'DE', 'france': 'FR', 'netherlands': 'NL', 'the netherlands': 'NL', 'belgium': 'BE',
  'luxembourg': 'LU', 'switzerland': 'CH', 'austria': 'AT', 'spain': 'ES', 'portugal': 'PT',
  'italy': 'IT', 'sweden': 'SE', 'norway': 'NO', 'denmark': 'DK', 'finland': 'FI', 'iceland': 'IS',
  'poland': 'PL', 'czech republic': 'CZ', 'czechia': 'CZ', 'slovakia': 'SK', 'hungary': 'HU',
  'romania': 'RO', 'bulgaria': 'BG', 'greece': 'GR', 'croatia': 'HR', 'serbia': 'RS', 'ukraine': 'UA',
  'russia': 'RU', 'russian federation': 'RU', 'turkey': 'TR', 'türkiye': 'TR', 'israel': 'IL',
  'united arab emirates': 'AE', 'saudi arabia': 'SA', 'qatar': 'QA', 'kuwait': 'KW', 'egypt': 'EG',
  'south africa': 'ZA', 'nigeria': 'NG', 'kenya': 'KE', 'morocco': 'MA', 'estonia': 'EE',
  'latvia': 'LV', 'lithuania': 'LT', 'moldova': 'MD', 'georgia': 'GE', 'kazakhstan': 'KZ',
  'seychelles': 'SC', 'mauritius': 'MU', 'cyprus': 'CY', 'malta': 'MT', 'gibraltar': 'GI',
  'isle of man': 'IM', 'jersey': 'JE', 'guernsey': 'GG', 'belize': 'BZ', 'panama': 'PA',
  'costa rica': 'CR', 'bahamas': 'BS', 'bermuda': 'BM', 'cayman islands': 'KY',
  'british virgin islands': 'VG', 'virgin islands': 'VI', 'puerto rico': 'PR'
};
/* ISO 3166-1 alpha-2 已分配代码白名单（+UK 保留码，实际使用常见）：
   两字母值只有在名单内才认作国家码，WA 这类州代码直接拒绝（v3.7.3）。 */
const ISO_ALPHA2 = new Set(('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW UK').split(' '));
function vcardCountry(entities) {
  const two = v => {
    const s = String(v == null ? '' : v).trim().toUpperCase();
    return ISO_ALPHA2.has(s) ? s : null;
  };
  const byName = v => {
    const s = String(v == null ? '' : v).trim().toLowerCase().replace(/\s+/g, ' ');
    return RDAP_COUNTRY_NAMES[s] || null;
  };
  /* adr 组件数组 index 6 = country（RFC 6350）；值可能是 ISO 代码或国家名 */
  function fromAdrValue(val) {
    if (Array.isArray(val)) {
      const c = val[6];
      return two(c) || byName(c);
    }
    if (typeof val === 'string') {
      /* 字符串形态不是结构化组件，尾段可能是州代码：只认国家名整名映射 */
      const parts = val.split(/[,;]/).map(s => s.trim()).filter(Boolean);
      const last = parts[parts.length - 1];
      return byName(last);
    }
    return null;
  }
  /* adr label 是格式化地址（RFC 9083 不保证行序），国家名在末行
     （ARIN 用字面 \n 分隔）。只认国家名整名映射，绝不取末尾两字母：
     地址以 "Mountain View, CA" 结尾时 CA 是加州、不是加拿大（v3.7.3）。 */
  function fromLabel(label) {
    if (!label) return null;
    const lines = String(label).split(/\\n|\n/).map(s => s.trim()).filter(Boolean);
    if (!lines.length) return null;
    const last = lines[lines.length - 1];
    const seg = last.split(',').map(s => s.trim()).filter(Boolean);
    const tail = seg[seg.length - 1];
    return byName(tail) || byName(last);
  }
  function fromEntity(e) {
    const v = (e && e.vcardArray && e.vcardArray[1]) || [];
    for (const x of v) {
      if (!x) continue;
      if (x[0] === 'adr') {
        const c = fromAdrValue(x[3]) || fromLabel(x[1] && x[1].label);
        if (c) return c;
      }
      if (x[0] === 'country') {
        const raw = Array.isArray(x[3]) ? x[3][0] : x[3];
        const c = two(raw) || byName(raw);
        if (c) return c;
      }
    }
    return null;
  }
  /* 角色优先：registrant（登记主体）> administrative > technical > 其余；
     嵌套 entities 递归收集后按同一优先级取 */
  const rank = e => {
    const roles = (e && e.roles) || [];
    if (roles.includes('registrant')) return 0;
    if (roles.includes('administrative')) return 1;
    if (roles.includes('technical')) return 2;
    return 3;
  };
  const all = [];
  (function collect(list) {
    for (const e of (list || [])) {
      if (!e) continue;
      all.push(e);
      collect(e.entities);
    }
  })(entities);
  all.sort((a, b) => rank(a) - rank(b));
  for (const e of all) {
    const c = fromEntity(e);
    if (c) return c;
  }
  return null;
}

/* RDAP 语义分类（v3.7）：地址块 name（netname）+ remarks/descr 文本。
   地址池命名（PPPoE/CPE/pool/DSL/broadband…）是宽带地址池层面的登记证据，
   强于聚合站住宅标签，但不证明动态/独享；托管命名同理。两者可同时命中，
   都如实返回、由共识层列明冲突，不在这里先行裁决。词界匹配防误伤
   （如 nameserver 不算 server）。 */
function classifyRdapSemantic(text) {
  /* 驼峰拆分：IpAddressPool -> Ip Address Pool；连字符/下划线作分隔 */
  const t = String(text || '').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[-_]+/g, ' ');
  const res = t.match(/\b(pppoe|cpe|pool|dsl|adsl|vdsl|broadband|fttx|ftth|dhcp|dialup|residential|dynamic)\b/i);
  /* cloud/hosting/datacenter 允许复合词（CLOUDFLARENET 旧口径就靠子串命中）；
     server 须词界，防 nameserver 误伤 */
  const host = t.match(/(datacenter|data center|hosting|cloud|colocation|\bservers?\b|\bvps\b|\bcolo\b|\bdedicated\b)/i);
  return { residential: res ? res[1].toLowerCase() : null, hosting: host ? host[1].toLowerCase() : null };
}

/* RDAP：RIR 注册库一手数据。登记国是原生判定的唯一依据，RDAP 一失败
   原生就变待核、同 IP 时好时坏（用户实证）。
   根因（2026-12-25 实测）：旧路径全走 rdap.org 跳转服务，该服务限流
   严重——20 次请求 7 次 HTTP 429、1 次超时，重试同一端点大概率再撞
   429；ARIN 直连同 IP 20/20 成功、中位 211ms。故改 IANA bootstrap
   （data.iana.org/rdap/ipv4|ipv6.json，内存缓存 24h）把 IP 映射到
   所属 RIR 后直连其 RDAP，rdap.org 只作末位兜底。
   尝试序列：直连 RIR → 直连 RIR（退避后）→ rdap.org；无直连映射时
   rdap.org 三试退避。429/5xx/403/406/超时/网络/非 JSON/空记录都算
   可重试（403/406 是部分 RIR 的 WAF/内容协商毛病，换端点常可解）；
   404 是「无注册记录」的确定答复——直连 404 可能是 bootstrap 映射
   过期，仍试 rdap.org 一次，rdap.org 也 404 才抛错。
   登记缓存：成功结果留内存 7 天；全败（或成功但无登记国且缓存有）
   时用旧值并标 stale+年龄，原生徽标不闪烁。serverless 跨实例不共享
   内存，冷实例靠前端静默重查兜底。 */
const BOOT_TTL = 24 * 3600 * 1000;
const BOOT = { v4: null, v6: null };
const REG_TTL = 7 * 24 * 3600 * 1000;
const REG_CACHE = new Map();
const rdapSleep = ms => new Promise(r => setTimeout(r, ms));

function ipBig(ip) {
  if (isIPv4(ip)) return ip.split('.').reduce((a, n) => (a << 8n) + BigInt(n), 0n);
  const parts = ip.split('::');
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts[1] ? parts[1].split(':') : [];
  const full = head.concat(Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), tail);
  return full.reduce((a, h) => (a << 16n) + BigInt(parseInt(h || '0', 16)), 0n);
}
function prefixMatch(ip, cidr) {
  const [base, bitsS] = String(cidr).split('/');
  const bits = Number(bitsS);
  const total = isIPv4(ip) ? 32 : 128;
  if (!Number.isFinite(bits) || bits < 0 || bits > total) return -1;
  if (bits === 0) return 0;
  const shift = BigInt(total - bits);
  return (ipBig(ip) >> shift) === (ipBig(base) >> shift) ? bits : -1;
}
async function rdapBaseFor(ip) {
  const fam = isIPv4(ip) ? 'v4' : 'v6';
  let boot = BOOT[fam];
  if (!boot || Date.now() - boot.at > BOOT_TTL) {
    try {
      const d = await getJSON('https://data.iana.org/rdap/ip' + fam + '.json', 2500);
      if (d && Array.isArray(d.services)) boot = BOOT[fam] = { at: Date.now(), services: d.services };
    } catch (e) { /* bootstrap 拿不到就用旧的/没有，落 rdap.org 兜底 */ }
  }
  if (!boot) return null;
  let best = null, bestBits = -1;
  for (const svc of boot.services) {
    const prefixes = svc[0] || [], urls = svc[1] || [];
    const https = urls.find(u => /^https:\/\//.test(u));
    if (!https) continue;
    for (const cidr of prefixes) {
      const bits = prefixMatch(ip, cidr);
      if (bits > bestBits) { bestBits = bits; best = https; }
    }
  }
  return best ? best.replace(/\/?$/, '/') : null;
}
function rdapRetryable(msg) {
  return /abort|timeout|timed out|fetch failed|network|socket|ECONN|ETIMEDOUT|EAI_AGAIN|返回非 JSON|无注册记录/i.test(msg) ||
    /^HTTP (403|406|429|5\d\d)$/.test(msg);
}
async function s_rdap(ip) {
  const base = await rdapBaseFor(ip).catch(() => null);
  const direct = base ? base + 'ip/' + encodeURIComponent(ip) : null;
  const viaOrg = 'https://rdap.org/ip/' + encodeURIComponent(ip);
  const plan = direct ? [direct, direct, viaOrg] : [viaOrg, viaOrg, viaOrg];
  let d = null, lastErr = null, incomplete = null;
  for (let i = 0; i < plan.length; i++) {
    if (i) await rdapSleep(i === 1 ? 400 : 1000);
    try {
      const got = await getJSON(plan[i], 3000);
      if (!got || (!got.name && !got.handle && !got.startAddress)) throw new Error('无注册记录');
      /* 记录在但登记国取不到（entities 空等）：先留作不完整结果，
         继续试下一端点，全都这样才用它（诚实待核，不猜） */
      const ctry = got.country || vcardCountry(got.entities);
      if (!ctry && i < plan.length - 1) { incomplete = incomplete || got; continue; }
      d = got; break;
    } catch (e) {
      lastErr = e;
      const msg = String((e && e.message) || e);
      if (/^HTTP 404$/.test(msg)) {
        if (plan[i] === viaOrg) break;      /* 兜底也 404：确定无记录 */
        continue;                            /* 直连 404 可能映射过期，试兜底 */
      }
      if (!rdapRetryable(msg)) break;
    }
  }
  if (!d) d = incomplete;
  if (!d) {
    const cached = REG_CACHE.get(ip);
    if (cached && Date.now() - cached.at < REG_TTL) {
      const ageH = Math.round((Date.now() - cached.at) / 360000) / 10;
      const stale = JSON.parse(JSON.stringify(cached.result));
      stale.fields.stale = true; stale.fields.staleAgeHours = ageH;
      stale.facts.rdapStale = true;
      stale.say += '（RDAP 本次查询失败，登记信息为 ' + ageH + ' 小时前缓存）';
      return stale;
    }
    throw lastErr || new Error('RDAP 查询失败');
  }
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
  /* remarks：[{title, description:[...]}]（ARIN/RIPE/APNIC 实测同构）；
     descr 在 RDAP 里并入 remarks 的 description，无独立字段 */
  const remarksText = (d.remarks || []).map(r =>
    [r && r.title].concat((r && r.description) || []).filter(Boolean).join(' ')).join('；');
  const semantic = classifyRdapSemantic([d.name || '', remarksText].join(' '));
  const vcCountry = vcardCountry(d.entities);
  let country = d.country || vcCountry || null;
  let countrySource = d.country ? 'rdap' : (vcCountry ? 'rdap-entity-address' : null);
  /* 本次取不到登记国但缓存里有：借旧登记国并标 stale，不闪烁 */
  let staleCountry = false;
  if (!country) {
    const cached = REG_CACHE.get(ip);
    if (cached && cached.result.facts.rdapCountry && Date.now() - cached.at < REG_TTL) {
      country = cached.result.facts.rdapCountry;
      countrySource = 'rdap-cache-stale';
      staleCountry = true;
    }
  }
  const result = {
    id: 'rdap', name: 'RDAP 注册库', group: 'reg', keyless: true,
    say: '地址块 ' + (d.name || d.handle || '—') + (country ? '（' + country + (countrySource === 'rdap-entity-address' ? '，取自登记主体地址' : countrySource === 'rdap-cache-stale' ? '，取自此前缓存，RDAP 本次未返回' : '') + '）' : '；注册库未登记注册国') +
         (d.startAddress ? '；范围 ' + d.startAddress + ' – ' + (d.endAddress || '') : '') +
         (holder ? '；登记主体 ' + holder : '') + (events.registration ? '；注册于 ' + events.registration : '') +
         (semantic.residential ? '；登记语义含地址池命名「' + semantic.residential + '」（宽带地址池倾向，不证明动态/独享）' : '') +
         (semantic.hosting ? '；登记语义含托管命名「' + semantic.hosting + '」' : ''),
    score: null,
    fields: {
      name: d.name || null, handle: d.handle || null, type: d.type || null, country,
      countrySource, stale: staleCountry || undefined,
      startAddress: d.startAddress || null, endAddress: d.endAddress || null,
      parentHandle: d.parentHandle || null, holder,
      registration: events.registration || null, lastChanged: events.lastChanged || null,
      rir: (d.port43 || '').replace('whois.', '') || null,
      remarks: remarksText || null, semantic
    },
    ev: [],
    facts: { rdapName: d.name || null, rdapCountry: country, rdapHolder: holder, registered: events.registration || null, rdapSemantic: semantic, rdapRemarks: remarksText || null, rdapStale: staleCountry || undefined }
  };
  if (country && !staleCountry) {
    if (REG_CACHE.size >= CACHE_MAX) { const f = REG_CACHE.keys().next().value; if (f) REG_CACHE.delete(f); }
    REG_CACHE.set(ip, { at: Date.now(), result: JSON.parse(JSON.stringify(result)) });
  }
  return result;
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

/* RIPEstat：BGP 宣告 + RPKI（RIPE NCC 一手采集） */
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
/* 多起源 RPKI 聚合（v3.7.5 四值）：按 RFC 6811 每个起源宣告独立校验，
   聚合不得掩盖非法起源——
   - valid：至少一起源 valid 且无 invalid（查询失败的起源在 say 里注明，
     不改变 valid 结论：已有合规宣告在路由）；
   - partial：valid 与 invalid 并存（或 invalid 与 notfound 并存）——
     存在非法起源宣告，触发 warning 旗标，不再被 valid 掩盖；
   - invalid：全部已知起源 invalid 且无查询失败；
   - unknown-partial：已知起源全 invalid 但另有起源查询失败——未知起源
     可能 valid，不冒充全 invalid；
   - notfound：无 valid/invalid，只有无 ROA（+可能的查询失败，say 注明）；
   - 全部查询失败返回 null。纯函数供离线测试。 */
function aggregateRpki(origins) {
  const list = (origins || []).filter(Boolean);
  const known = list.filter(o => o.status && !/^unknown$/i.test(o.status));
  const failed = list.length - known.length;
  if (!known.length) return null;
  const hasValid = known.some(o => /^valid$/i.test(o.status));
  const hasInvalid = known.some(o => /^invalid/i.test(o.status));
  const hasNotfound = known.some(o => /notfound/i.test(o.status));
  if (hasValid && hasInvalid) return 'partial';
  if (hasInvalid && hasNotfound) return 'partial';
  if (hasValid) return 'valid';
  if (hasInvalid) return failed ? 'unknown-partial' : 'invalid';
  if (hasNotfound) return 'notfound';
  return known[0].status;
}
async function s_rpki_multi(asns, prefix) {
  const uniq = Array.from(new Set((asns || []).map(a => String(a).replace(/^AS/i, '')).filter(Boolean)));
  if (!uniq.length || !prefix) throw new Error('无 ASN / 前缀');
  if (uniq.length === 1) {
    const one = await s_rpki(uniq[0], prefix);
    one.fields.origins = [{ asn: 'AS' + uniq[0], status: one.fields.status, roas: one.fields.roas }];
    return one;
  }
  const settled = await Promise.all(uniq.map(async a => {
    try {
      const r = await s_rpki(a, prefix);
      return { asn: 'AS' + a, status: r.fields.status, roas: r.fields.roas };
    } catch (e) {
      return { asn: 'AS' + a, status: null, roas: null, error: e.message };
    }
  }));
  const status = aggregateRpki(settled);
  if (!status) throw new Error('多起源 RPKI 全部查询失败');
  const roas = settled.reduce((n, o) => n + (o.roas || 0), 0);
  return {
    id: 'rpki', name: 'RIPEstat RPKI', group: 'reg', keyless: true,
    say: 'RPKI 校验状态：' + status + '（多起源 ' +
      settled.map(o => o.asn + '=' + (o.status || '查询失败')).join('、') +
      (status === 'partial' ? '；存在非法起源宣告，与合规/无 ROA 起源并存'
          + (settled.some(o => !o.status) ? '，且另一起源查询失败未查明' : '')
        : status === 'unknown-partial' ? '；已知起源 invalid，另一起源查询失败未查明，不冒充全 invalid'
        : settled.some(o => !o.status) ? '；另一起源查询失败未查明'
        : '；各起源结论一致') + '）',
    score: null,
    fields: { status, roas, origins: settled, description: null },
    ev: [],
    facts: { rpki: status, rpkiOrigins: settled }
  };
}
/* ASN 确定性选取（v3.7.3）：候选已按优先级排好（RIPEstat network-info
   第一，与前缀同源同口径；回退 ip-api → ipapi.is → proxycheck → ipwho），
   取第一个有效者。响应快慢不再影响选谁，两次查询结果可复现。 */
function pickDeterministicAsn(candidates) {
  for (const c of (candidates || [])) {
    if (!c || c.asn == null) continue;
    const a = String(c.asn).replace(/^AS/i, '').trim();
    if (/^\d+$/.test(a)) return { asn: a, source: c.source || null };
  }
  return { asn: null, source: null };
}

/* RIPEstat routing-history 解析（v3.7）：接口会连覆盖前缀（less-specific）
   一起返回，必须只认与查询前缀完全一致的条目，否则起源数会被母段污染
   （实测 23.236.71.0/24 返回了 23.0.0.0/8、0.0.0.0/1 等覆盖段）。
   当前起源起始 = 当前 ASN 在该前缀上最后一段连续 timeline 的起点
   （相邻段间隔 ≤2 天视为连续，RIPEstat 按可见性切段）。 */
function parseRoutingHistory(data, prefix, currentAsn, nowMs) {
  const byOrigin = (data && data.by_origin) || [];
  const origins = [];
  let currentSince = null;
  byOrigin.forEach(o => {
    (o.prefixes || []).forEach(pf => {
      if (pf.prefix !== prefix) return;
      origins.push(String(o.origin));
      if (currentAsn && String(o.origin) === String(currentAsn)) {
        const tls = (pf.timelines || []).slice().sort((a, b) => String(a.starttime).localeCompare(String(b.starttime)));
        let start = null, prevEnd = null;
        tls.forEach(t => {
          const st = Date.parse(t.starttime), en = Date.parse(t.endtime);
          if (!isFinite(st)) return;
          if (prevEnd == null || st - prevEnd > 2 * 864e5) start = t.starttime;
          if (isFinite(en)) prevEnd = en;
        });
        currentSince = start;
      }
    });
  });
  if (!origins.length) return null;
  const sinceMs = currentSince ? Date.parse(currentSince) : NaN;
  const ageDays = isFinite(sinceMs) ? Math.floor(((nowMs || Date.now()) - sinceMs) / 864e5) : null;
  return {
    prefix, origins, originCount: origins.length,
    currentOrigin: currentAsn ? String(currentAsn) : null,
    currentSince, currentOriginAgeDays: ageDays,
    recentOriginChange: ageDays != null && ageDays >= 0 && ageDays < 90
  };
}
async function s_routing_history(prefix, asn) {
  const d = await getJSON('https://stat.ripe.net/data/routing-history/data.json?resource=' + encodeURIComponent(prefix), 8000);
  const h = parseRoutingHistory(d && d.data, prefix, asn);
  if (!h) throw new Error('该前缀无路由历史记录');
  return {
    id: 'ripehist', name: 'RIPEstat 路由历史', group: 'reg', keyless: true,
    say: '前缀 ' + prefix + ' 历史起源 ' + h.originCount + ' 个（' + h.origins.map(a => 'AS' + a).join('、') + '）' +
         (h.currentSince ? '；当前起源 AS' + h.currentOrigin + ' 自 ' + String(h.currentSince).slice(0, 10) +
           (h.recentOriginChange ? '（不足 90 天，历史信誉参考价值打折）' : '') : ''),
    score: null, fields: h, ev: [], facts: { routingHistory: h }
  };
}

/* PeeringDB 多条记录选记录（v3.7.5 严格排序）：状态等级 ok(0) >
   status 缺失(1) > 非 ok(2，如 deleted/pending)，同级内 asn 精确匹配
   优先、再按原序。旧版把 status 缺失当 ok 同等优先，排前面的无状态
   记录会胜过后面的 ok 记录；非 ok 精确记录也不再优先于 ok 记录。
   纯函数供离线测试。 */
function selectPdbRecord(records, asn) {
  const list = Array.isArray(records) ? records.filter(Boolean) : [];
  if (!list.length) return null;
  const rank = r => !r.status ? 1 : /^ok$/i.test(String(r.status)) ? 0 : 2;
  return list
    .map((r, i) => ({ r, i }))
    .sort((a, b) =>
      rank(a.r) - rank(b.r) ||
      ((b.r.asn != null && String(b.r.asn) === String(asn)) ? 1 : 0) -
      ((a.r.asn != null && String(a.r.asn) === String(asn)) ? 1 : 0) ||
      a.i - b.i)[0].r;
}
/* PeeringDB：运营方在库里的自报网络类型 */
async function s_pdb(asn) {
  if (!asn) throw new Error('无 ASN');
  const d = await getJSON('https://www.peeringdb.com/api/net?asn=' + asn, 9000);
  const n = selectPdbRecord(d && d.data, asn);
  if (!n) throw new Error('未登记');
  const ev = [];
  const it = String(n.info_type || '');
  /* info_type 描述的是「运营方属于哪一类网络」，不等于「这条地址是住宅
     还是企业」：大运营商 ASN 下同样挂机房/企业段。v3.7.3 起 ISP/cable/dsl
     只作 grade C 弱旁证（k=info 不进家族计票），文案标明运营方自报；
     Content/Enterprise 同为自报但指向部署侧，维持 grade B 计票不变，
     避免无谓翻动既有 hosting/business 样本判定。 */
  if (/^isp$/i.test(it) || /cable|dsl/i.test(it)) {
    ev.push({ k: 'info', txt: 'PeeringDB 运营方自报类型：' + it + '（运营方自报，只说明运营方网络类别，不证明本条 IP 是住宅，弱旁证不计票）', grade: 'C' });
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
      asn: n.asn != null ? n.asn : null, status: n.status || null,
      records: (d.data || []).length,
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
      /* Status 0（NOERROR 无答）与 Status 3（NXDOMAIN）都是解析器对
         「这个名字没有 PTR」的确定答复，任一解析器给出即可确认无 PTR；
         Status 2（SERVFAIL）/ 超时 / 网络错误则不算数，继续换下一个解析器，
         两个都不行就抛错 —— 上层记 unknown，绝不能记成无 PTR。 */
      if (d && (d.Status === 0 || d.Status === 3)) return { ptr: null, err: null, definitive: true };
      last = new Error('DoH Status ' + ((d && d.Status) || '?'));
    } catch (e) { last = e; }
  }
  throw (last || new Error('DoH 不可达'));
}

/* ============================================================
   L3 公开名录对质（v3.2 新增）—— 命中与否是事实，不是评分
   ------------------------------------------------------------
   名录来源（全部已于 2026-12-09 实测可用，见 DESIGN-5LAYER.md）：
   - Tor 官方出口名单：check.torproject.org/torbulkexitlist（纯 IPv4 列表）
   - X4BNet 机房段 / VPN 段：github.com/X4BNet/lists_vpn（CIDR，v4+v6）
   - Mullvad 官方中继名单：api.mullvad.net/www/relays/all/（JSON，精确 IP）
   弃用 firehol：level1 混有 bogon 保留段（如 0.0.0.0/8）与滥用源清单，
   语义是「攻击 / 保留段」而非网络属性，拿来做属性证据会系统性误伤。
   名录在热实例内存里缓存 1 小时；拉取失败时用上次成功结果（并标注
   fetchedAt），从未成功则整层降级为「未查」，绝不拿空名单冒充「未命中」。
   只有「命中」产生证据；「未命中」什么都不证明（名单永远不全），
   因此未命中不进 evidence、不进计票，只在 consensus.listHits 里记 checked。
   ============================================================ */
async function getText(url, ms = 15000, maxBytes = 8 * 1024 * 1024) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'user-agent': UA } });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const txt = await r.text();
    if (txt.length > maxBytes) throw new Error('响应过大（' + txt.length + ' 字节）');
    return txt;
  } finally { clearTimeout(t); }
}
function ipv4ToInt(s) {
  const p = String(s || '').split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x)) return null;
    const v = Number(x);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}
function parseCidr4(text) {
  const ranges = [];
  for (const raw of String(text).split('\n')) {
    const s = raw.trim();
    if (!s || s[0] === '#') continue;
    const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(s);
    if (m) {
      const base = ipv4ToInt(m[1]);
      const bits = Number(m[2]);
      if (base == null || bits > 32) continue;
      const size = Math.pow(2, 32 - bits);
      const start = Math.floor(base / size) * size;
      ranges.push([start, start + size - 1]);
    } else {
      const v = ipv4ToInt(s);
      if (v != null) ranges.push([v, v]);
    }
  }
  ranges.sort((a, b) => (a[0] - b[0]) || (a[1] - b[1]));
  return ranges;
}
function inRanges4(v, ranges) {
  let lo = 0, hi = ranges.length - 1, cand = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (ranges[mid][0] <= v) { cand = mid; lo = mid + 1; } else hi = mid - 1;
  }
  return cand >= 0 && v <= ranges[cand][1];
}
function ipv6ToBig(s) {
  const parts = String(s || '').toLowerCase().split('::');
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts[1] ? parts[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  if (fill < 0) return null;
  const full = head.concat(Array(fill).fill('0'), tail);
  if (full.length !== 8) return null;
  let hex = '';
  for (const h of full) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return null;
    hex += h.padStart(4, '0');
  }
  try { return BigInt('0x' + hex); } catch (e) { return null; }
}
function parseCidr6(text) {
  const ranges = [];
  for (const raw of String(text).split('\n')) {
    const s = raw.trim();
    if (!s || s[0] === '#') continue;
    const m = /^([0-9a-fA-F:]+)\/(\d{1,3})$/.exec(s);
    if (m) {
      const base = ipv6ToBig(m[1]);
      const bits = BigInt(m[2]);
      if (base == null || bits > 128n) continue;
      const size = 1n << (128n - bits);
      const start = (base / size) * size;
      ranges.push([start, start + size - 1n]);
    } else {
      const v = ipv6ToBig(s);
      if (v != null) ranges.push([v, v]);
    }
  }
  ranges.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)));
  return ranges;
}
function inRanges6(v, ranges) {
  let lo = 0, hi = ranges.length - 1, cand = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (ranges[mid][0] <= v) { cand = mid; lo = mid + 1; } else hi = mid - 1;
  }
  return cand >= 0 && v <= ranges[cand][1];
}
const LIST_TTL = 60 * 60 * 1000;
const LIST_STATE = { at: 0, data: null, inflight: null };
async function fetchLists() {
  const one = async fn => { try { return await fn(); } catch (e) { return null; } };
  const [torTxt, dc4Txt, dc6Txt, vpn4Txt, vpn6Txt, mvJson] = await Promise.all([
    one(() => getText('https://check.torproject.org/torbulkexitlist')),
    one(() => getText('https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt')),
    one(() => getText('https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt')),
    one(() => getText('https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt')),
    one(() => getText('https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt')),
    one(() => getJSON('https://api.mullvad.net/www/relays/all/', 15000))
  ]);
  const data = { fetchedAt: new Date().toISOString(), ok: {}, tor4: null, dc4: null, dc6: null, vpn4: null, vpn6: null, mv4: null, mv6: null };
  if (torTxt) {
    data.tor4 = new Set();
    torTxt.split('\n').forEach(l => { const v = ipv4ToInt(l.trim()); if (v != null) data.tor4.add(v); });
    data.ok.tor = data.tor4.size > 0;
  }
  if (dc4Txt) { data.dc4 = parseCidr4(dc4Txt); data.ok.x4bDatacenter = data.dc4.length > 0; }
  if (dc6Txt) { data.dc6 = parseCidr6(dc6Txt); }
  if (vpn4Txt) { data.vpn4 = parseCidr4(vpn4Txt); data.ok.x4bVpn = data.vpn4.length > 0; }
  if (vpn6Txt) { data.vpn6 = parseCidr6(vpn6Txt); }
  if (Array.isArray(mvJson)) {
    data.mv4 = new Set(); data.mv6 = new Set();
    mvJson.forEach(r => {
      if (!r) return;
      const v4 = ipv4ToInt(r.ipv4_addr_in); if (v4 != null) data.mv4.add(v4);
      if (r.ipv6_addr_in) { const b = ipv6ToBig(r.ipv6_addr_in); if (b != null) data.mv6.add(b.toString(16)); }
    });
    data.ok.mullvad = data.mv4.size > 0;
  }
  return data;
}
async function getLists() {
  if (LIST_STATE.data && Date.now() - LIST_STATE.at < LIST_TTL) return LIST_STATE.data;
  if (LIST_STATE.inflight) return LIST_STATE.inflight;
  LIST_STATE.inflight = fetchLists()
    .then(d => {
      LIST_STATE.inflight = null;
      if (d && (d.ok.tor || d.ok.x4bDatacenter || d.ok.x4bVpn || d.ok.mullvad)) {
        LIST_STATE.data = d; LIST_STATE.at = Date.now();
        return d;
      }
      return LIST_STATE.data; /* 全部拉取失败：有旧缓存用旧的，没有就 null（整层降级） */
    })
    .catch(() => { LIST_STATE.inflight = null; return LIST_STATE.data; });
  return LIST_STATE.inflight;
}
/* 名录命中查询：返回 hits + 本次真正查过的名单（checked）。
   查不到的名单不出现在 checked 里 —— 前端据此区分「查了没命中」与「没查」。 */
function listMembership(ip, lists) {
  if (!lists) return null;
  const hits = { tor: false, vpnProvider: null, vpnRange: false, datacenterRange: false };
  const checked = [];
  if (isIPv4(ip)) {
    const v = ipv4ToInt(ip);
    if (lists.tor4) { checked.push('Tor 官方出口名单'); hits.tor = lists.tor4.has(v); }
    if (lists.dc4) { checked.push('X4BNet 机房段'); hits.datacenterRange = inRanges4(v, lists.dc4); }
    if (lists.vpn4) { checked.push('X4BNet VPN 段'); hits.vpnRange = inRanges4(v, lists.vpn4); }
    if (lists.mv4) { checked.push('Mullvad 官方中继名单'); if (lists.mv4.has(v)) hits.vpnProvider = 'Mullvad'; }
  } else {
    const b = ipv6ToBig(ip);
    if (b != null) {
      if (lists.dc6) { checked.push('X4BNet 机房段（IPv6）'); hits.datacenterRange = inRanges6(b, lists.dc6); }
      if (lists.vpn6) { checked.push('X4BNet VPN 段（IPv6）'); hits.vpnRange = inRanges6(b, lists.vpn6); }
      if (lists.mv6) { checked.push('Mullvad 官方中继名单'); if (lists.mv6.has(b.toString(16))) hits.vpnProvider = 'Mullvad'; }
      /* Tor 官方 bulk 名单只有 IPv4：IPv6 目标不算查过 Tor 名单 */
    }
  }
  return { hits, checked, fetchedAt: lists.fetchedAt };
}

/* ============================================================
   L2 物理测量仲裁（v3.2 新增）—— Globalping 延迟仲裁
   ------------------------------------------------------------
   原理：光在光纤里约 200 km/ms，往返时延给出探针↔目标距离的物理上限。
   数据库说西雅图、另一半说纽约时，从两地各发一次 ping：真位置一侧的
   本地探针 min-RTT 必然是个位数毫秒，错误一侧必然是跨大陆的几十毫秒，
   这不是任何数据库的「意见」，是测出来的。
   规则：只在地理有分歧时触发（?deep=1 放宽到「非全票一致」）；
   总预算 ≤12 秒，API 失败 / 超时 / 目标不响应 ICMP 一律静默降级为
   无仲裁（arbitration=null 或 winner=null），绝不编造赢家。
   仲裁结果只进 consensus.geo.arbitration，不覆盖投票产生的 geo 值：
   「多数票说 X、物理测量说 Y」两个事实都摆出来，由前端并列展示。
   ============================================================ */
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function globalpingArbitrate(ip, candidates, opts) {
  const budgetMs = (opts && opts.budgetMs) || 12000;
  const startedAt = Date.now();
  const locs = [];
  const seenCity = new Set();
  (candidates || []).forEach(c => {
    if (!c || !c.city) return;
    const key = String(c.city).toLowerCase();
    if (seenCity.has(key)) return;
    seenCity.add(key);
    const loc = { city: c.city };
    if (c.country && /^[A-Za-z]{2}$/.test(c.country)) loc.country = c.country.toUpperCase();
    locs.push({ loc, candidate: c.city });
  });
  /* 固定观察点：与候选城市重合的跳过；它们既作 Anycast 判据（多地都低延迟
     = 目标在多地都有落点），也作候选城市无本地探针时的距离旁证。 */
  [['Los Angeles', 'US'], ['Frankfurt', 'DE'], ['Singapore', 'SG']].forEach(([city, cc]) => {
    if (seenCity.has(city.toLowerCase())) return;
    seenCity.add(city.toLowerCase());
    locs.push({ loc: { city, country: cc }, candidate: null });
  });
  if (!locs.length) return null;
  let mid = null;
  try {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 8000);
    const r = await fetch('https://api.globalping.io/v1/measurements', {
      method: 'POST', signal: ctl.signal,
      headers: { 'user-agent': UA, 'content-type': 'application/json' },
      body: JSON.stringify({ type: 'ping', target: ip, locations: locs.map(x => x.loc), limit: locs.length, measurementOptions: { packets: 3 } })
    });
    clearTimeout(t);
    if (!r.ok) return null; /* 限流 / 参数问题：静默降级 */
    const created = await r.json();
    mid = created && created.id;
    if (!mid) return null;
  } catch (e) { return null; }
  let result = null;
  while (Date.now() - startedAt < budgetMs) {
    await sleep(1500);
    try {
      const d = await getJSON('https://api.globalping.io/v1/measurements/' + encodeURIComponent(mid), 6000);
      if (d && (d.status === 'finished' || d.status === 'offline')) { result = d; break; }
    } catch (e) { /* 单次轮询失败不放弃，等下一轮 */ }
  }
  if (!result) return { method: 'latency', winner: null, reason: 'measurement-timeout', evidence: [], anycastSuspected: false, note: 'Globalping 测量在预算时间内未完成，本次不做物理仲裁。' };
  const evidence = [];
  (result.results || []).forEach(rr => {
    const p = rr.probe || {};
    const st = (rr.result && rr.result.stats) || {};
    evidence.push({
      vantage: (p.city || '?') + (p.country ? ', ' + p.country : ''),
      probeCity: p.city || null, probeCountry: p.country || null,
      probeAsn: p.asn || null, minRttMs: st.min != null ? Number(st.min) : null,
      avgRttMs: st.avg != null ? Number(st.avg) : null, loss: st.loss != null ? Number(st.loss) : null
    });
  });
  const responsive = evidence.filter(e => e.minRttMs != null);
  if (!responsive.length) {
    return { method: 'latency', winner: null, reason: 'target-no-response', evidence, anycastSuspected: false, note: '目标对所有探针的 ICMP ping 均无响应（可能屏蔽 ping），物理仲裁无数据，不下结论。' };
  }
  /* Anycast 判据：≥3 个互不相同城市的探针 min-RTT 都 <25ms，
     说明目标在多地同时有落点，单点城市之争本身无意义。 */
  const lowCities = new Set(responsive.filter(e => e.minRttMs < 25).map(e => String(e.probeCity || '').toLowerCase()));
  const anycastSuspected = lowCities.size >= 3;
  /* 候选城市本地延迟：探针实际所在城市与候选城市同名才算数
     （Globalping 可能就近分配探针，实际城市以返回的 probe.city 为准） */
  const candScores = (candidates || []).filter(c => c && c.city).map(c => {
    const local = responsive.filter(e => String(e.probeCity || '').toLowerCase() === String(c.city).toLowerCase());
    return { city: c.city, localMin: local.length ? Math.min.apply(null, local.map(e => e.minRttMs)) : null };
  });
  let winner = null, reason = null;
  if (anycastSuspected) {
    reason = 'anycast-suspected';
  } else {
    const withLocal = candScores.filter(c => c.localMin != null).sort((a, b) => a.localMin - b.localMin);
    if (!withLocal.length) reason = 'no-local-probe';
    else if (withLocal.length === 1) {
      if (withLocal[0].localMin <= 20) winner = withLocal[0].city;
      else reason = 'local-rtt-too-high';
    } else if (withLocal[0].localMin <= 20 && withLocal[1].localMin - withLocal[0].localMin >= 15) {
      winner = withLocal[0].city;
    } else reason = 'margin-too-small';
  }
  return {
    method: 'latency', winner, reason,
    candidates: candScores,
    evidence, anycastSuspected,
    elapsedMs: Date.now() - startedAt,
    note: anycastSuspected
      ? '多个相距遥远的城市探针都测到 <25ms 低延迟：目标疑似 Anycast（多地落点），单点城市定位无意义。'
      : winner
        ? '物理仲裁支持「' + winner + '」：该市本地探针 min-RTT 显著低于其它候选城市（光速上限约束，伪造不了）。仲裁不覆盖地理投票值，两者并列展示。'
        : '物理仲裁未能定案（' + (reason || '证据不足') + '）：探针数据已列明，地理结论维持投票结果并保留分歧标记。'
  };
}

/* ============================================================
   L2b 探针抽查（v3.3 新增）—— 无分歧时的轻量 Globalping 抽查
   ------------------------------------------------------------
   仲裁解决「数据库互相打架」；抽查防的是「数据库一致地错」：各家
   共用上游或集体过时时，投票可以全票一致地把 IP 放错城市。抽查
   只花一次测量（共识城市本地探针 + 两个远端观察点，预算 ≤6 秒），
   用物理延迟验共识城市的大方向。
   判定（保守，只抓大错）：
   - 全部观察点 min-RTT <25ms → anycast（多地落点，城市仅供参考）；
   - 本地探针被另一观察点快出 ≥30ms 且本地 ≥80ms → inconsistent
     （物理上目标不可能在共识城市），主函数另追加警告旗标；
   - 本地探针最快且 ≤ 物理合理上限（1.5 × 大圆下限 + 25ms，下限
     40ms 吸收末端链路噪声）→ consistent；
   - 其余中间带（近邻城市之争、本地探针略慢、延迟偏高但不到铁证）
     → 返回 null，沉默：抽查只在证据清楚时说话。
   本地探针按「离共识坐标最近」认领（Globalping 按请求城市就近
   分配探针，小城市本地没有探针时就近落在邻近城市，按返回的探针
   经纬度认领，不按城市名硬对），但认领有半径门：自报距离
   ≤500km 才算本地；且志愿者探针自报位置可能失实——自报距离
   ≥1000km 却测出低于物理下限 70% 的 RTT 的探针，位置不可信
   （locationSuspect），剔出一切位置推理。没有合格本地探针时
   抽查沉默。结果永不改写地理投票值。
   ============================================================ */
const VANTAGE_CITIES = [
  { city: 'Los Angeles', country: 'US', lat: 34.0522, lon: -118.2437, continent: 'NA' },
  { city: 'New York', country: 'US', lat: 40.7128, lon: -74.0060, continent: 'NA' },
  { city: 'Chicago', country: 'US', lat: 41.8781, lon: -87.6298, continent: 'NA' },
  { city: 'Toronto', country: 'CA', lat: 43.6532, lon: -79.3832, continent: 'NA' },
  { city: 'Frankfurt', country: 'DE', lat: 50.1109, lon: 8.6821, continent: 'EU' },
  { city: 'London', country: 'GB', lat: 51.5074, lon: -0.1278, continent: 'EU' },
  { city: 'Singapore', country: 'SG', lat: 1.3521, lon: 103.8198, continent: 'AS' },
  { city: 'Tokyo', country: 'JP', lat: 35.6762, lon: 139.6503, continent: 'AS' },
  { city: 'Mumbai', country: 'IN', lat: 19.0760, lon: 72.8777, continent: 'AS' },
  { city: 'Sydney', country: 'AU', lat: -33.8688, lon: 151.2093, continent: 'OC' },
  { city: 'Sao Paulo', country: 'BR', lat: -23.5505, lon: -46.6333, continent: 'SA' },
  { city: 'Johannesburg', country: 'ZA', lat: -26.2041, lon: 28.0473, continent: 'AF' }
];
function haversineKm(lat1, lon1, lat2, lon2) {
  const R = 6371, toRad = d => d * Math.PI / 180;
  const dLat = toRad(lat2 - lat1), dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return 2 * R * Math.asin(Math.min(1, Math.sqrt(a)));
}
async function globalpingSpotCheck(ip, target, opts) {
  const budgetMs = (opts && opts.budgetMs) || 6000;
  const startedAt = Date.now();
  if (!target || !target.city) return null;
  const hasCoords = target.lat != null && target.lon != null && isFinite(target.lat) && isFinite(target.lon);
  /* 观察点：A 共识城市本地；B 异大陆最远固定点；C 同大陆 ≥1200km
     的区域远点（同大陆无合适点时退到异大陆次远点）。固定点离共识
     坐标 <400km 的一律剔除（与本地探针重复、没有抽查价值）。
     无坐标时退化为仲裁同款固定观察点（去掉与共识城市同名的）。 */
  const locs = [];
  const localLoc = { city: target.city };
  if (target.country && /^[A-Za-z]{2}$/.test(target.country)) localLoc.country = String(target.country).toUpperCase();
  locs.push(localLoc);
  if (hasCoords) {
    const withDist = VANTAGE_CITIES
      .map(v => Object.assign({}, v, { distKm: haversineKm(target.lat, target.lon, v.lat, v.lon) }))
      .filter(v => v.distKm >= 400);
    let homeContinent = null, homeDist = Infinity;
    VANTAGE_CITIES.forEach(v => {
      const d = haversineKm(target.lat, target.lon, v.lat, v.lon);
      if (d < homeDist) { homeDist = d; homeContinent = v.continent; }
    });
    const otherCont = withDist.filter(v => v.continent !== homeContinent).sort((a, b) => b.distKm - a.distKm);
    const regional = withDist.filter(v => v.continent === homeContinent && v.distKm >= 1200).sort((a, b) => b.distKm - a.distKm);
    const picks = [];
    if (otherCont.length) picks.push(otherCont[0]);
    if (regional.length) picks.push(regional[0]);
    else if (otherCont.length > 1) picks.push(otherCont[1]);
    picks.forEach(v => locs.push({ city: v.city, country: v.country }));
  } else {
    [['Los Angeles', 'US'], ['Frankfurt', 'DE'], ['Singapore', 'SG']]
      .filter(([city]) => city.toLowerCase() !== String(target.city).toLowerCase())
      .slice(0, 2)
      .forEach(([city, cc]) => locs.push({ city, country: cc }));
  }
  let mid = null;
  try {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 3500);
    const r = await fetch('https://api.globalping.io/v1/measurements', {
      method: 'POST', signal: ctl.signal,
      headers: { 'user-agent': UA, 'content-type': 'application/json' },
      body: JSON.stringify({ type: 'ping', target: ip, locations: locs, limit: locs.length, measurementOptions: { packets: 3 } })
    });
    clearTimeout(t);
    if (!r.ok) return null; /* 限流 / 参数问题：静默降级 */
    const created = await r.json();
    mid = created && created.id;
    if (!mid) return null;
  } catch (e) { return null; }
  let result = null;
  while (Date.now() - startedAt < budgetMs) {
    await sleep(1000);
    try {
      const d = await getJSON('https://api.globalping.io/v1/measurements/' + encodeURIComponent(mid), 3000);
      if (d && (d.status === 'finished' || d.status === 'offline')) { result = d; break; }
    } catch (e) { /* 单次轮询失败不放弃，等下一轮 */ }
  }
  if (!result) return null; /* 预算内没测完：不产出抽查（沉默，不是失败结论） */
  const evidence = [];
  (result.results || []).forEach(rr => {
    const p = rr.probe || {};
    const st = (rr.result && rr.result.stats) || {};
    evidence.push({
      vantage: (p.city || '?') + (p.country ? ', ' + p.country : ''),
      probeCity: p.city || null, probeCountry: p.country || null,
      probeAsn: p.asn || null,
      probeLat: p.latitude != null ? Number(p.latitude) : null,
      probeLon: p.longitude != null ? Number(p.longitude) : null,
      minRttMs: st.min != null ? Number(st.min) : null,
      avgRttMs: st.avg != null ? Number(st.avg) : null, loss: st.loss != null ? Number(st.loss) : null,
      distKm: null, locationSuspect: false
    });
  });
  const responsive = evidence.filter(e => e.minRttMs != null);
  if (!responsive.length) return null; /* 目标对 ICMP 无响应：抽查无数据 */
  /* 给每条证据标注「探针自报位置离共识坐标多远」与「位置是否可疑」：
     志愿者探针的自报城市可能失实（实测：自报洛杉矶的探针对宾州目标
     测出 9.8ms，低于其自报距离的光速下限 35ms —— 探针实际不在洛杉矶）。
     自报距离 ≥1000km 且实测 RTT 低于物理下限 70% 的，位置不可信，
     标记 locationSuspect 并剔出一切位置推理（它的速度不能归给它
     自报的城市）；RTT 本身仍留在 evidence 里给人看。 */
  responsive.forEach(e => {
    let d = null;
    if (hasCoords && e.probeLat != null && e.probeLon != null) d = haversineKm(target.lat, target.lon, e.probeLat, e.probeLon);
    else if (e.probeCity && String(e.probeCity).toLowerCase() === String(target.city).toLowerCase()) d = 0;
    e.distKm = d != null ? Math.round(d) : null;
    e.locationSuspect = !!(e.distKm != null && e.distKm >= 1000 && e.minRttMs < (e.distKm / 100) * 0.7);
  });
  const fastestAll = responsive.reduce((a, b) => (b.minRttMs < a.minRttMs ? b : a));
  /* 本地条目认领：位置可信、且自报距离 ≤500km（大都会 / 近区域尺度）
     里最近的那个。3500km 外的探针测得再快也不是「本地探针」——
     没有合格本地探针时抽查不表态（anycast 判定除外，它不需要本地）。 */
  const local = responsive
    .filter(e => !e.locationSuspect && e.distKm != null && e.distKm <= 500)
    .reduce((a, b) => (!a || b.distKm < a.distKm ? b : a), null);
  /* Anycast 判据与仲裁一致：所有观察点（含异大陆）都 <25ms，
     说明目标多地有落点 —— 这不是不一致，是城市本身无意义。 */
  if (responsive.every(e => e.minRttMs < 25)) {
    return {
      checked: true, verdict: 'anycast', consensusCity: target.city,
      nearestVantage: fastestAll.vantage,
      minRttMs: local ? local.minRttMs : fastestAll.minRttMs,
      localVantage: local ? local.vantage : null, localDistKm: local ? local.distKm : null,
      evidence, elapsedMs: Date.now() - startedAt,
      note: '所有观察点（含异大陆远端）min-RTT 都 <25ms：目标疑似 Anycast（多地落点），城市定位仅供参考，抽查不判对错。'
    };
  }
  if (!local) return null; /* 无合格本地探针：抽查无从表态，沉默 */
  const trustworthy = responsive.filter(e => !e.locationSuspect);
  const fastest = trustworthy.reduce((a, b) => (b.minRttMs < a.minRttMs ? b : a));
  const cityRtt = local.minRttMs;
  /* 物理合理上限：光纤往返下限 ≈ 距离(km)/100 ms；本地探针离共识
     坐标越远下限越高。1.5 倍 + 25ms 裕量，下限 40ms 吸收末端噪声。 */
  const lbMs = local.distKm != null ? local.distKm / 100 : 0;
  const ceiling = Math.max(1.5 * lbMs + 25, 40);
  const fastestOther = trustworthy.filter(e => e !== local)
    .reduce((a, b) => (!a || b.minRttMs < a.minRttMs ? b : a), null);
  let verdict = null;
  if (fastestOther && cityRtt - fastestOther.minRttMs >= 30 && cityRtt >= 80) verdict = 'inconsistent';
  else if (cityRtt <= fastest.minRttMs && cityRtt <= ceiling) verdict = 'consistent';
  if (!verdict) return null; /* 中间带：证据不足以表态，沉默 */
  return {
    checked: true, verdict, consensusCity: target.city,
    nearestVantage: fastest.vantage, minRttMs: cityRtt,
    localVantage: local.vantage, localDistKm: local.distKm,
    evidence, elapsedMs: Date.now() - startedAt,
    note: verdict === 'inconsistent'
      ? '探针抽查与数据库共识不一致：共识城市本地探针（' + local.vantage + '）min-RTT ' + cityRtt + 'ms，而最快探针在 ' + fastest.vantage + '（' + fastest.minRttMs + 'ms）—— 物理上目标更接近后者，数据库的城市共识可能过时或错误。已追加警告旗标；地理投票值未改。'
      : '探针抽查与数据库共识一致：共识城市本地探针（' + local.vantage + '）min-RTT ' + cityRtt + 'ms 为各观察点最低，且在物理合理上限（约 ' + Math.round(ceiling) + 'ms）内。'
  };
}
/* 抽查 inconsistent → facts.flags 警告旗标（主函数调用）。
   字段双写：severity/txt 是 v3.2 前端 flags 渲染的既有口径，
   level/text 是本旗标的规格字段 —— 两套都给，哪套渲染都成立。 */
function probeGeoFlag(pc) {
  if (!pc || pc.verdict !== 'inconsistent') return null;
  const txt = '探针抽查与数据库地理共识不一致：共识城市 ' + pc.consensusCity + ' 的本地探针（' + (pc.localVantage || '—') + '）min-RTT 为 ' + pc.minRttMs + 'ms，最快探针在 ' + pc.nearestVantage + ' —— 物理测量与数据库共识矛盾，数据库的城市定位可能过时或错误。本旗标只提示矛盾、不改判：地理投票值维持原样，该城市结论按「待核」读。';
  return { type: 'probe-geo-inconsistent', severity: 'warning', level: 'warning', txt, text: txt };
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
/* AbuseIPDB 举报类别（官方 category id 1-23） */
const ABUSE_CATEGORIES = {
  1: 'DNS Compromise', 2: 'DNS Poisoning', 3: 'Fraud Orders', 4: 'DDoS Attack',
  5: 'FTP Brute-Force', 6: 'Ping of Death', 7: 'Phishing', 8: 'Fraud VoIP',
  9: 'Open Proxy', 10: 'Web Spam', 11: 'Email Spam', 12: 'Blog Spam',
  13: 'VPN IP', 14: 'Port Scan', 15: 'Hacking', 16: 'SQL Injection',
  17: 'Spoofing', 18: 'Brute-Force', 19: 'Bad Web Bot', 20: 'Exploited Host',
  21: 'Web App Attack', 22: 'SSH', 23: 'IoT Targeted'
};
/* 举报时间衰减汇总（v3.7）：只聚合计数/类别/举报者，不存 comment 原文。
   口径：90 天内无举报 → 陈年记录，有效分封顶 10；90 天内仅 1 条且单类别
   → 旧/孤例，有效分封顶 25（不判恶意）；近期多条或多类别才按原置信度
   进风险聚合。无 verbose 明细时（reports 缺席）不衰减，保持旧口径。 */
function summarizeAbuseReports(reports, confidence, nowMs) {
  const now = nowMs || Date.now();
  const list = Array.isArray(reports) ? reports : null;
  if (!list) return { hasDetail: false, effectiveScore: confidence };
  let r30 = 0, r90 = 0;
  const cats90 = new Set(), reporters90 = new Set(), catsAll = new Set();
  list.forEach(r => {
    const t = Date.parse(r && r.reportedAt);
    const cats = (r && r.categories) || [];
    /* 日期无法解析的举报整条跳过（类别也不入集）；未来日期（age 为负，
       留 1 天时钟容差）不算近期举报，防坏数据阻止时间衰减（v3.7.3） */
    if (!isFinite(t)) return;
    cats.forEach(c => catsAll.add(c));
    const age = (now - t) / 864e5;
    if (age >= -1 && age <= 30) r30++;
    if (age >= -1 && age <= 90) {
      r90++;
      cats.forEach(c => cats90.add(c));
      if (r.reporterId != null) reporters90.add(r.reporterId);
    }
  });
  let effectiveScore = confidence, decayNote = null;
  if (list.length && r90 === 0) { effectiveScore = Math.min(confidence, 10); decayNote = '90 天内无举报，陈年记录衰减'; }
  else if (r90 === 1 && cats90.size <= 1) { effectiveScore = Math.min(confidence, 25); decayNote = '90 天内仅 1 条单类别举报，孤例衰减'; }
  const nameOf = set => Array.from(set).map(c => ABUSE_CATEGORIES[c] || ('类别' + c));
  return {
    hasDetail: true, reports30d: r30, reports90d: r90,
    categories90d: nameOf(cats90), categoriesAll: nameOf(catsAll),
    reporters90d: reporters90.size, effectiveScore, decayNote,
    recentMultiCategory: r90 >= 2 || cats90.size >= 2
  };
}
async function s_abuseipdb(ip, key) {
  const d = await getJSON('https://api.abuseipdb.com/api/v2/check?ipAddress=' + encodeURIComponent(ip) + '&maxAgeInDays=365&verbose', 9000, {
    key: key, accept: 'application/json'
  });
  const r = (d && d.data) || {};
  const conf = Number(r.abuseConfidenceScore || 0);
  const sum = summarizeAbuseReports(r.reports, conf);
  const ev = [];
  if (conf >= 50 && (!sum.hasDetail || sum.recentMultiCategory)) {
    ev.push({ k: 'proxy', grade: 'C',
      txt: 'AbuseIPDB 滥用置信度 ' + conf + '，近期举报 ' + (sum.reports90d != null ? sum.reports90d : '?') +
        ' 条' + (sum.categories90d && sum.categories90d.length ? '（' + sum.categories90d.join('、') + '）' : '') +
        '；经代理转发的流量举报会落在出口 IP 上，不直接算线路主人' });
  } else if (sum.hasDetail && sum.decayNote && (r.totalReports || 0) > 0) {
    ev.push({ k: 'info', grade: 'C',
      txt: 'AbuseIPDB 有历史举报 ' + (r.totalReports || 0) + ' 条，但' + sum.decayNote + '，不作恶意判定' });
  }
  return {
    id: 'abuseipdb', name: 'AbuseIPDB', group: 'risk', keyless: false,
    say: '滥用置信度 ' + conf + '/100；举报 ' + (r.totalReports || 0) + ' 次' +
         (sum.hasDetail ? '（90 天内 ' + sum.reports90d + ' 条' +
           (sum.categories90d.length ? '，类别 ' + sum.categories90d.join('、') : '') + '）' : '') +
         (r.lastReportedAt ? '；最近 ' + r.lastReportedAt : '') + (r.usageType ? '；用途 ' + r.usageType : '') +
         (sum.decayNote ? '；' + sum.decayNote + '，有效分 ' + sum.effectiveScore : ''),
    score: sum.effectiveScore,
    fields: {
      abuseConfidenceScore: conf, effectiveScore: sum.effectiveScore,
      totalReports: r.totalReports || 0, lastReportedAt: r.lastReportedAt || null,
      reports30d: sum.reports30d != null ? sum.reports30d : null,
      reports90d: sum.reports90d != null ? sum.reports90d : null,
      categories90d: sum.categories90d || [], reporters90d: sum.reporters90d != null ? sum.reporters90d : null,
      decayNote: sum.decayNote || null,
      usageType: r.usageType || null, isp: r.isp || null, domain: r.domain || null,
      countryCode: r.countryCode || null, isTor: !!r.isTor, isWhitelisted: r.isWhitelisted
    },
    ev,
    risk: { name: 'AbuseIPDB', score: sum.effectiveScore, say: '滥用置信度 ' + conf + '/100（众包举报' + (sum.decayNote ? '，经时间衰减有效分 ' + sum.effectiveScore : '') + '）' },
    facts: { abuse: { confidence: conf, effectiveScore: sum.effectiveScore, reports: r.totalReports || 0, reports90d: sum.reports90d != null ? sum.reports90d : null, categories90d: sum.categories90d || [], lastReported: r.lastReportedAt || null, usageType: r.usageType || null }, usage: r.usageType ? mapUsage(r.usageType) : null }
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
  /* as_usage_type 是 ASN 级用途，与地址级 usage_type 分开读：两者可不一致，
     ASN 是 DCH 不证明这个地址托管，地址是 DCH 才是目标级证据（v3.6） */
  const asUsage = d.as_usage_type || d.asn_usage_type || (d.asn && d.asn.usage_type) || null;
  const ptype = d.proxy && (d.proxy.proxy_type || d.proxy.type) || null;
  const fraud = d.fraud_score != null ? Number(d.fraud_score) : (d.proxy && d.proxy.fraud_score != null ? Number(d.proxy.fraud_score) : null);
  const ev = [];
  const pt = String(ptype || '').toUpperCase();
  if (/RES/.test(pt)) ev.push({ k: 'residentialProxy', txt: 'IP2Proxy proxy_type=' + ptype + '（住宅代理）', grade: 'B' });
  if (/VPN/.test(pt)) ev.push({ k: 'vpn', txt: 'IP2Proxy proxy_type=' + ptype + '（VPN）', grade: 'B' });
  if (/TOR/.test(pt)) ev.push({ k: 'tor', txt: 'IP2Proxy proxy_type=' + ptype + '（Tor）', grade: 'B' });
  if (/PUB|WEB/.test(pt)) ev.push({ k: 'proxy', txt: 'IP2Proxy proxy_type=' + ptype + '（公开代理）', grade: 'B' });
  if (/DCH|SES/.test(pt)) ev.push({ k: 'hosting', txt: 'IP2Proxy proxy_type=' + ptype + '（数据中心 / 搜索引擎）', grade: 'B' });
  /* v3.6：usage_type=DCH 本身即地址级托管证据（此前只认 proxy_type=DCH，
     usage 已标 DCH 但 proxy_type 为空时整条证据被漏掉）；与上一条同家族，
     只在 proxy_type 未覆盖时补，避免同一事实双份展示 */
  if (/^(DCH|SES)$/i.test(String(usage || '')) && !/DCH|SES/.test(pt)) {
    ev.push({ k: 'hosting', txt: 'IP2Location usage_type=' + usage + '（地址用途为数据中心 / 搜索引擎）', grade: 'B' });
  }
  if (d.is_data_center === true && !ev.some(e => e.k === 'hosting')) {
    ev.push({ k: 'hosting', txt: 'IP2Location is_data_center=true（数据中心标记）', grade: 'B' });
  }
  if (d.is_residential_proxy === true && !/RES/.test(pt)) {
    ev.push({ k: 'residentialProxy', txt: 'IP2Location is_residential_proxy=true（住宅代理标记）', grade: 'B' });
  }
  if (asUsage && String(asUsage).toUpperCase() !== String(usage || '').toUpperCase()) {
    ev.push({ k: 'info', grade: 'C', txt: 'IP2Location as_usage_type=' + asUsage + ' 与地址 usage_type=' + (usage || '—') + ' 不一致：前者是 ASN 级用途、后者是地址级用途，分开读，不以 ASN 用途定性本地址' });
  }
  return {
    id: 'ip2location', name: 'IP2Location.io / IP2Proxy', group: 'risk', keyless: false,
    say: '使用类型 ' + (usage || '—') + '；代理类型 ' + (ptype || '未标代理') + '；欺诈分 ' + (fraud == null ? '—' : fraud) + '/99',
    score: fraud,
    fields: {
      usage_type: usage, as_usage_type: asUsage, proxy_type: ptype, fraud_score: fraud, country_code: d.country_code || null,
      is_data_center: d.is_data_center === true, is_residential_proxy: d.is_residential_proxy === true,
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
    if (!x || typeof x !== 'object') return { s: null, r: null, px: null, dc: null, ext: null, err: null, resproxy: null, boolResproxy: null };
    const inner = (x.scamalytics && typeof x.scamalytics === 'object') ? x.scamalytics : null;
    const src = inner || x;
    const s = src.scamalytics_score != null ? src.scamalytics_score
      : (src.score != null ? src.score : null);
    const r = (src.scamalytics_risk != null ? src.scamalytics_risk : (src.risk != null ? src.risk : null));
    const sp = src.scamalytics_proxy || src.proxy;
    const px = (sp && typeof sp === 'object') ? (sp.is_vpn === true || sp.is_resproxy === true) : (sp === true ? true : (sp === false || sp === 'no' ? false : null));
    const dc = (sp && typeof sp === 'object' && sp.is_datacenter != null) ? sp.is_datacenter : null;
    /* residential_proxy_DBI（v3.7，官方 v3 文档 Premium 字段）：服务商/首末见/
       天数。Essential 档这些字段是 placeholder 字符串 "PREMIUM FIELD - upgrade
       to view"，必须防御性过滤，绝不当真实值。字段名以官方文档示例为准：
       is_resproxy / score / proxy_type / last_proxy_provider / first_seen_at /
       last_seen_at / num_days_seen（数值可能是字符串）。 */
    const extDs = (x && x.external_datasources) || (src && src.external_datasources) || {};
    const dbi = (extDs && extDs.residential_proxy_DBI) || null;
    const clean = v => (v == null || (typeof v === 'string' && /PREMIUM FIELD/i.test(v))) ? null : v;
    let resproxy = null;
    if (dbi && typeof dbi === 'object') {
      const cand = {
        isResproxy: dbi.is_resproxy === true ? true : (dbi.is_resproxy === false ? false : null),
        score: clean(dbi.score) != null && isFinite(Number(clean(dbi.score))) ? Number(clean(dbi.score)) : null,
        proxyType: clean(dbi.proxy_type),
        provider: clean(dbi.last_proxy_provider),
        firstSeenAt: clean(dbi.first_seen_at),
        lastSeenAt: clean(dbi.last_seen_at),
        daysSeen: clean(dbi.num_days_seen) != null && isFinite(Number(clean(dbi.num_days_seen))) ? Number(clean(dbi.num_days_seen)) : null
      };
      if (cand.isResproxy != null || cand.provider || cand.lastSeenAt) resproxy = cand;
    }
    const boolResproxy = (sp && typeof sp === 'object' && sp.is_resproxy === true) ? true : null;
    const ext = src.is_blacklisted_external != null ? src.is_blacklisted_external : null;
    let err = null;
    /* 原写法 inner === null && x.status === 'error' 靠 && 优先于 || 才成立，逻辑本身无误；
       v3.1 只加显式括号防后人改动踩优先级，语义不变。 */
    if (src.status === 'error' || src.status === 'fail' || (inner === null && x.status === 'error')) {
      err = src.error || src.message || ('接口返回状态 ' + src.status);
    }
    return { s, r, px, dc, ext, err, resproxy, boolResproxy };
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
  /* 带日期住宅代理记录（v3.7）：30 天内活跃 = 当前用途证据（grade B 进计票）；
     31-180 天 = 近期历史（grade C 进计票）；超过 180 天只作历史说明（info，
     不进计票，不等于当前共享）；只有布尔标记无日期 = 当前标记（grade B）。 */
  const ev = [];
  const rp = p.resproxy;
  let rpAgeDays = null, rpDateAnomaly = false;
  if (rp && rp.lastSeenAt) {
    const t = Date.parse(String(rp.lastSeenAt).replace(' ', 'T') + (/Z|[+-]\d{2}:?\d{2}$/.test(String(rp.lastSeenAt)) ? '' : 'Z'));
    if (isFinite(t)) {
      rpAgeDays = Math.floor((Date.now() - t) / 864e5);
      /* 日期字段存在但为未来（留 1 天容差）：坏数据不当当前证据（v3.7.3） */
      if (rpAgeDays < -1) rpDateAnomaly = true;
    } else {
      /* 日期字段存在却无法解析：与「无日期纯布尔标记」分开，不当当前证据 */
      rpDateAnomaly = true;
    }
  }
  const rpDesc = rp ? ('住宅代理记录' + (rp.provider ? '（服务商 ' + rp.provider + '）' : '') +
    (rp.firstSeenAt ? '，首次 ' + String(rp.firstSeenAt).slice(0, 10) : '') +
    (rp.lastSeenAt ? '，最后 ' + String(rp.lastSeenAt).slice(0, 10) : '') +
    (rp.daysSeen != null ? '，累计 ' + rp.daysSeen + ' 天' : '')) : null;
  if (rp && rp.isResproxy === true) {
    if (rpDateAnomaly) {
      ev.push({ k: 'info', grade: 'C', txt: 'Scamalytics ' + rpDesc + '：日期异常（last_seen_at 无法解析或为未来日期），不当作当前住宅代理证据，只作记录说明' });
    } else if (rpAgeDays != null && rpAgeDays > 180) {
      ev.push({ k: 'info', grade: 'C', txt: 'Scamalytics ' + rpDesc + '：最后活跃已超 180 天，只作历史说明，不证明当前仍在共享' });
    } else {
      ev.push({ k: 'residentialProxy', grade: rpAgeDays != null && rpAgeDays > 30 ? 'C' : 'B', ageDays: rpAgeDays,
        txt: 'Scamalytics ' + rpDesc + (rpAgeDays != null ? '（' + rpAgeDays + ' 天前活跃）' : '') });
    }
  } else if (p.boolResproxy === true) {
    ev.push({ k: 'residentialProxy', grade: 'B', txt: 'Scamalytics is_resproxy=true（住宅代理标记，无服务商/日期明细）' });
  }
  return {
    id: 'scamalytics', name: 'Scamalytics', group: 'risk', keyless: false,
    say: '欺诈风险分 ' + num + '/100（' + riskTxt + '）'
      + (p.px != null ? '；代理 ' + (p.px ? '是' : '否') : '')
      + (p.dc != null ? '；数据中心 ' + (p.dc ? '是' : '否') : '')
      + (rpDesc ? '；' + rpDesc : ''),
    score: num,
    fields: { score: num, risk: p.r || null, proxy: p.px, datacenter: p.dc, external_blacklist: p.ext, residential_proxy: rp ? Object.assign({}, rp, { ageDays: rpAgeDays, dateAnomaly: rpDateAnomaly }) : null, status: (d && d.scamalytics && d.scamalytics.status) || (d && d.status) || null },
    ev,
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

/* Layer3 Intel 开放接口（v3.6 新增，免费无密钥）：ISP Proxy 专项情报。
   不对称权重（2026-12-23 盲测教训）：
   - type=isp_proxy 是专项正向识别，强证据，进 residential-proxy 计票；
   - type=residential 只是弱支持，不进计票 —— vmiss 机房 IP 就被它误标
     residential/risk 0，单信这一票正是 ondvv 当初翻车的原因；真家宽
     确认仍须登记 / PTR / 其他库印证。
   - risk 分不进风险聚合：reasons 只有 isp_proxy 时它是属性分不是恶意分，
     进聚合会在纯净度里与代理属性重复扣分。score 恒 null，只展示字段。
   - proxy_map.exits_24 是同 /24 住宅代理出口数（24 指网段不是小时），
     只作同段背景，不归责目标、不扣分，统计窗官方未完全披露。
   - 免费接口缺实时住宅代理出口字段：未检出代理标记 ≠ 不存在，
     文案不得写成「非住宅代理」。 */
async function s_layer3(ip) {
  const d = await getJSON('https://api.layer3intel.com/open/' + encodeURIComponent(ip), 8000);
  if (!d || typeof d !== 'object' || !d.type) throw new Error('返回里没有 type 字段');
  const type = String(d.type);
  const flags = d.flags || {};
  const risk = d.risk || {};
  const net = d.network || {};
  const routing = d.routing || {};
  const pmap = d.proxy_map || {};
  const loc = d.location || {};
  const ev = [];
  if (type === 'isp_proxy') {
    ev.push({ k: 'residentialProxy', grade: 'A',
      txt: 'Layer3 专项分类 isp_proxy（ISP 画像的托管代理出口）' +
        (net.type ? '，network.type=' + net.type : '') +
        ' —— 专项正向识别，压过双 ISP / DSL / Fixed Line 等组织标签' });
  } else if (type === 'datacenter_proxy') {
    ev.push({ k: 'proxy', grade: 'B', txt: 'Layer3 专项分类 datacenter_proxy（数据中心代理出口）' });
    ev.push({ k: 'hosting', grade: 'B', txt: 'Layer3 分类 datacenter_proxy，部署在数据中心' });
  } else if (type === 'hosting') {
    ev.push({ k: 'hosting', grade: 'B', txt: 'Layer3 分类 hosting（托管 / 数据中心属性）' });
  } else if (type === 'mobile') {
    ev.push({ k: 'mobile', grade: 'B', txt: 'Layer3 分类 mobile（移动网络）' });
  } else if (type === 'business') {
    ev.push({ k: 'business', grade: 'C', txt: 'Layer3 分类 business（企业 / 机构网络属性）' });
  } else if (type === 'residential') {
    ev.push({ k: 'info', grade: 'C',
      txt: 'Layer3 分类 residential（住宅网络属性，弱支持）：只作旁证不进计票，' +
        '不能单独确认真家宽（机房地址也有被误标 residential 的实测案例）；' +
        '免费接口缺实时住宅代理字段，未检出代理标记不等于不存在' });
  } else if (type === 'isp') {
    ev.push({ k: 'info', grade: 'C',
      txt: 'Layer3 分类 isp（普通 ISP 网络属性）：组织层分类，分不清家庭还是企业接入，不作住宅证明' });
  }
  if (flags.vpn) ev.push({ k: 'vpn', grade: 'B', txt: 'Layer3 标记 vpn=true' });
  if (flags.tor) ev.push({ k: 'tor', grade: 'B', txt: 'Layer3 标记 tor=true' });
  if (d.sharing === 'mobile') ev.push({ k: 'mobile', grade: 'B', txt: 'Layer3 sharing=mobile（移动共享出口）' });
  const exits24 = pmap.exits_24 != null ? Number(pmap.exits_24) : null;
  const alwaysOn24 = pmap.always_on_24 != null ? Number(pmap.always_on_24) : null;
  return {
    id: 'layer3', name: 'Layer3 Intel', group: 'type', keyless: true,
    say: '分类 ' + type +
      (risk.score != null ? '；risk ' + risk.score + (risk.reasons && risk.reasons.length ? '（' + risk.reasons.join(', ') + '）' : '') : '') +
      (net.type ? '；网络类型 ' + net.type : '') +
      (exits24 != null ? '；同 /24 住宅代理出口 ' + exits24 + ' 个（邻居背景，统计窗未完全披露，不归责本 IP）' : '') +
      (d.sharing ? '；sharing=' + d.sharing : ''),
    score: null,
    fields: {
      type, risk_score: risk.score != null ? Number(risk.score) : null,
      risk_level: risk.level || null, risk_reasons: risk.reasons || [],
      flags: { anonymizer: !!flags.anonymizer, proxy: !!flags.proxy, vpn: !!flags.vpn, tor: !!flags.tor, relay: !!flags.relay, hosting: !!flags.hosting },
      network_type: net.type || null, asn: net.asn != null ? 'AS' + net.asn : null,
      company: net.company || null, prefix: net.prefix || null, rpki: net.rpki || null,
      routing_shape: routing.shape || null, routing_origins: routing.origins != null ? routing.origins : null,
      routing_current_since: routing.current_since || null,
      proxy_map_exits_24: exits24, proxy_map_always_on_24: alwaysOn24,
      sharing: d.sharing || null
    },
    geo: {
      country: loc.country || null, region: loc.region || null, city: loc.city || null,
      asn: net.asn != null ? 'AS' + net.asn : null, org: net.company || net.name || null
    },
    ev,
    facts: { layer3: { type, networkType: net.type || null, exits24, alwaysOn24, sharing: d.sharing || null } }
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

/* Shodan InternetDB（v3.7 新增，免费无密钥）：暴露服务快照（约每周更新，
   历史观测不是实时状态）。服务器型指纹是托管部署旁证，单独不作裁判：
   - SSH（22 端口或 OpenSSH CPE）或 ≥3 个服务器型端口 → hosting 证据
     （grade B，独立家族 shodan）；
   - 仅 80/443（哪怕带 nginx/apache CPE）不算：那只是一台 Web 服务器，
     大学/企业/家庭 NAS 都长这样（Stanford 171.67.215.200 实测教训，
     曾被 80/443+apache 误拖成 hosting）；真家宽样本 67 只有 443；
   - tags 含 proxy/vpn/tor → 对应行为证据（grade C）；
   - 404 = 未被扫描收录：查询成功、无记录，绝不反推家庭接入，
     按成功源登记（say 明说未收录），不产生任何证据。 */
async function s_shodan(ip) {
  let d;
  try {
    d = await getJSON('https://internetdb.shodan.io/' + encodeURIComponent(ip), 8000);
  } catch (e) {
    if (/HTTP 404/.test(e.message)) {
      return {
        id: 'shodan', name: 'Shodan InternetDB', group: 'type', keyless: true,
        say: '未被 Shodan 扫描收录（404）：只说明无暴露服务快照，不证明家庭接入，也不证明干净',
        score: null,
        fields: { recorded: false, ports: [], hostnames: [], tags: [], cpes: [], vulns: [] },
        ev: [], facts: { shodan: { recorded: false } }
      };
    }
    throw e;
  }
  if (!d || typeof d !== 'object' || !Array.isArray(d.ports)) throw new Error('返回结构异常');
  const ports = d.ports.map(Number).filter(isFinite);
  const cpes = Array.isArray(d.cpes) ? d.cpes : [];
  const tags = Array.isArray(d.tags) ? d.tags : [];
  const hostnames = Array.isArray(d.hostnames) ? d.hostnames : [];
  const vulns = Array.isArray(d.vulns) ? d.vulns : [];
  const serverPorts = ports.filter(x => [21, 22, 23, 25, 80, 443, 3306, 3389, 5432, 6379, 8080, 8443, 27017].includes(x));
  const cpeTxt = cpes.join(' ').toLowerCase();
  const sshLike = ports.includes(22) || cpeTxt.includes('openssh');
  const fingerprint = sshLike || serverPorts.length >= 3;
  const ev = [];
  if (fingerprint) {
    ev.push({ k: 'hosting', grade: 'B',
      txt: 'Shodan 快照服务器指纹：开放端口 ' + ports.join('/') +
        (cpes.length ? '，CPE ' + cpes.slice(0, 4).join('、') : '') +
        '（历史观测快照，约每周更新；家庭宽带被用作代理也可能暴露服务，单独不作裁判）' });
  } else if (ports.length) {
    ev.push({ k: 'info', grade: 'C',
      txt: 'Shodan 快照仅见端口 ' + ports.join('/') + '，无服务器型指纹组合，不作托管证据' });
  }
  if (tags.includes('proxy')) ev.push({ k: 'proxy', grade: 'C', txt: 'Shodan tags 含 proxy（扫描观测标记）' });
  if (tags.includes('vpn')) ev.push({ k: 'vpn', grade: 'C', txt: 'Shodan tags 含 vpn（扫描观测标记）' });
  if (tags.includes('tor')) ev.push({ k: 'tor', grade: 'C', txt: 'Shodan tags 含 tor（扫描观测标记）' });
  return {
    id: 'shodan', name: 'Shodan InternetDB', group: 'type', keyless: true,
    say: '暴露端口 ' + (ports.length ? ports.join('/') : '无') +
      (hostnames.length ? '；主机名 ' + hostnames.join('、') : '') +
      (tags.length ? '；tags ' + tags.join('、') : '') +
      (vulns.length ? '；漏洞标记 ' + vulns.length + ' 个' : '') +
      '（扫描快照，历史观测非实时）',
    score: null,
    fields: { recorded: true, ports, hostnames, tags, cpes, vulns, serverFingerprint: fingerprint },
    ev, facts: { shodan: { recorded: true, ports, serverFingerprint: fingerprint } }
  };
}

/* ============================================================
   共识层（v3.1 新增）—— 把「多源分辨」从前端猜测变成后端可核查的结论
   ------------------------------------------------------------
   为什么需要这一层：
   v3.0 只做取证（evidence / votes / riskScores 原样摊开），判定全压在前端，
   于是出现两类老问题：
   (1) 太紧：单个来源的一条标记就能翻案 —— 例如 ipregistry 一家的
       is_residential_proxy 就能把一个 IP 定成「住宅代理 / 伪家宽」，
       它一家数据过期或误标，结论就跟着错。
   (2) 太松：地理是「先到先得」、黑名单「0 命中」被当成干净、ASN 级的
       滥用分被当成这个 IP 的风险分 —— 证据明明互相矛盾，页面却只给一个值。
   共识层的原则（与取证层分开，互不污染）：
   - 按「来源家族」计票，不按来源个数：转售同一上游库的来源只算一票，
     避免同一份数据被换个马甲重复计权（家族划分见 SOURCE_FAMILIES）。
   - 属性判定分四级：confirmed（≥2 个独立家族同向且无人反对）/
     suspected（只有 1 个家族，单源未证）/ contested（有家族互相矛盾）/
     unknown（无任何属性证据）。单源永远到不了 confirmed。
   - 风险分按作用域分开：IP 级 / ASN 级 / 众包，三组各自列明；
     聚合只用 IP 级分的中位数并同时给出离散度（min/max/count），
     ASN 级分只作背景，永远不能单独把一个 IP 判成高风险。
   - 缺源只降「置信度」，不改「分数」：密钥源没配、免费源被限流时，
     结论的可信程度下调，但不因为少查了几家就把 IP 判松或判紧。
   - 黑名单给出 checked / notChecked 两张清单：「查了 N 家、0 命中」
     和「根本没查」是两回事，0 命中永远不等于干净。
   - PTR / rDNS 只作弱旁证（见 classifyPtr 与 consensus.ptr）：
     无 PTR（解析器给出确定负答复 Status 0 / 3）是弱负面信号；
     有 PTR 按主机名形态分偏住宅 / 偏机房 / 中性；查询失败（超时 /
     SERVFAIL）记未知 —— 查不到 ≠ 没有。PTR 永远 decisive=false，
     不进家族计票、不单独定性、不翻案，只在 attribute.signals 里露面。
   本层只新增 out.consensus 一个字段，v3.0 的全部旧字段形状不变。
   ============================================================ */

/* 来源 → 家族。家族是「独立性」的单位：同一家族内的来源共享上游数据或
   同一采集口径，合并计为一票。
   - registry：一手登记类（RDAP / RIPEstat / PeeringDB）。数据都源自 RIR
     登记与 BGP 宣告这同一事实层，PeeringDB 是运营方自报、同属登记口径，
     三者合为一个家族 —— 它们一致只能说明「登记事实一致」，不能算三票情报。
   - ipwho：ipwho.is 免费地理聚合，单独一个地理家族（v3.7.1 起删
     与之重复的 ip.sb）。
   - ip-api / ipapi.is / proxycheck：三家各自维护数据库，互为独立家族。
     （v3.3：proxycheck 仅保留家族标识用于识别与剔除 —— 它已降为参考源，
     属性主张不进计票、风险分不进聚合、失败不降置信，见 DESIGN-V33.md。）
   - 商业情报（ipregistry / IPQS / IP2Location / Scamalytics）：
     各家有独立的探测网络与建模，互为独立家族。
   - 众包威胁（AbuseIPDB / StopForumSpam / GreyNoise）：
     口径都是众包举报 / 社区情报，只参与风险与黑名单，不参与属性家族计票
     （GreyNoise 例外：malicious 是它自有传感网判定，仍只作风险证据）。 */
const SOURCE_FAMILIES = {
  rdap: 'registry', ripe: 'registry', rpki: 'registry', pdb: 'registry',
  ipapi: 'ip-api', ipapis: 'ipapi.is', proxycheck: 'proxycheck',
  who: 'ipwho',
  ipregistry: 'ipregistry', ipqs: 'ipqs', ip2location: 'ip2location',
  scamalytics: 'scamalytics',
  /* Layer3 Intel（v3.6）：ISP Proxy 专项情报，自有探测口径，独立家族 */
  layer3: 'layer3',
  /* Shodan InternetDB（v3.7）：自有扫描观测，独立家族 */
  shodan: 'shodan', ripehist: 'registry',
  abuseipdb: 'crowd-threat', sfs: 'crowd-threat', greynoise: 'crowd-threat',
  ptr: 'registry',
  /* L3 名录家族（v3.2）：Tor 官方名单 / X4BNet / Mullvad 官方名单同属
     「公开名录」这一个独立家族 —— 它们都是可核查的名单事实，但口径同类，
     合计只算一个家族，不许三个名单命中就冒充三家独立情报。 */
  lists: 'lists', torlist: 'lists', x4bnet: 'lists', mullvad: 'lists'
};
/* evidence 里只带来源显示名，反查回 source id 再取家族 */
const EVIDENCE_SRC_TO_ID = {
  'proxycheck.io': 'proxycheck', 'ip-api': 'ipapi', 'ipapi.is': 'ipapis',
  'ipwho.is': 'who', 'RDAP 注册库': 'rdap',
  'RIPEstat BGP': 'ripe', 'RIPEstat RPKI': 'rpki',
  'PeeringDB': 'pdb', 'StopForumSpam': 'sfs',
  'ipregistry': 'ipregistry', 'AbuseIPDB': 'abuseipdb',
  'IPQualityScore': 'ipqs', 'IP2Location.io / IP2Proxy': 'ip2location',
  'Scamalytics': 'scamalytics', 'GreyNoise': 'greynoise', 'Layer3 Intel': 'layer3',
  'Shodan InternetDB': 'shodan', 'RIPEstat 路由历史': 'ripehist',
  'Tor 官方出口名单': 'torlist', 'X4BNet 名录': 'x4bnet', 'Mullvad 官方中继名单': 'mullvad',
  '公开名录对质': 'lists'
};
function familyOf(id) { return SOURCE_FAMILIES[id] || ('src:' + (id || 'unknown')); }

/* 属性证据 kind → 共识层的主张（claim）。info 不构成主张，只作背景。
   proxy / vpn / tor 是「行为标记」，与 residentialProxy / hosting 一起
   构成对「干净住宅」的反方；residential 是正方主张。 */
const CLAIM_OF_KIND = {
  residential: 'residential', residentialProxy: 'residential-proxy',
  hosting: 'hosting', business: 'business', mobile: 'mobile',
  proxy: 'proxy', vpn: 'vpn', tor: 'tor'
};
/* 主张间的互斥关系（无序对，任一方向出现都算对立） */
const INCOMPATIBLE = [
  ['residential', 'residential-proxy'], ['residential', 'hosting'],
  ['residential', 'proxy'], ['residential', 'vpn'], ['residential', 'tor'],
  ['residential', 'business'], ['residential-proxy', 'hosting'],
  ['hosting', 'mobile']
  /* v3.6：['hosting','business'] 移出互斥表 —— 企业网络可以托管在机房，
     business 是组织属性、hosting 是部署属性，两者可同时成立 */
];
function incompatible(a, b) {
  return INCOMPATIBLE.some(p => (p[0] === a && p[1] === b) || (p[0] === b && p[1] === a));
}
/* 同票数时的主张优先级：越具体、越能解释其它标记的排前面 */
const CLAIM_PRIORITY = ['tor', 'residential-proxy', 'vpn', 'hosting', 'proxy', 'mobile', 'business', 'residential'];

/* PTR 主机名形态分类（弱信号）：只看命名习惯，不采信它自报的归属。
   - 机房 / 云形态：hosting / vps / server / cloud / colo 等词，或云厂商域名
   - 住宅形态：dynamic / pool / dsl / cable / cpe 等动态池命名，
     或主机名里带运营方名称（与 ASN 持有人 / ISP 名对得上）
   - 其它一律中性：大量正常 PTR（如 dns.google）既不加分也不减分 */
function classifyPtr(hostname, ctx) {
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!h) return { class: 'neutral', reason: '无 PTR 主机名' };
  const hostingTokens = ['hosting', 'vps', 'cloud', 'colo', 'datacenter', 'data-center', 'dedicated', 'server', 'servers', 'amazonaws', 'googleusercontent', 'azure', 'digitalocean', 'linode', 'vultr', 'ovh', 'hetzner', 'leaseweb', 'choopa', 'quadranet', 'psychz', 'colocrossing', 'm247', 'hostwinds', 'racknerd'];
  for (const t of hostingTokens) {
    if (h.includes(t)) return { class: 'hosting-like', reason: 'PTR 含机房 / 云命名特征「' + t + '」，偏托管侧' };
  }
  const ops = (ctx && ctx.operators) || [];
  const labels = h.split('.');
  /* 运营方名命中要有接入网形态才算数：主机名至少 3 段，或首段带数字
     （如 cust.comcast.net、68-34-x-x.hsd1.…）。像 dns.google 这种两段的
     运营方自有服务域名只是「官方 PTR」，不构成住宅证据，保持中性。 */
  const accessLike = labels.length >= 3 || /\d/.test(labels[0] || '');
  if (accessLike) {
    for (const op of ops) {
      const words = String(op || '').toLowerCase().split(/[^a-z0-9]+/).filter(w => w.length >= 4);
      for (const w of words) {
        if (h.includes(w)) return { class: 'residential-like', reason: 'PTR 含运营方名称「' + w + '」，与登记的 ASN 持有人 / ISP 对得上' };
      }
    }
  }
  const resTokens = ['dynamic', 'dyn-', '-dyn', 'pool', 'dsl', 'adsl', 'vdsl', 'cable', 'broadband', 'cpe', 'residential', 'dhcp', 'dialup', 'fios', 'home-'];
  for (const t of resTokens) {
    if (h.includes(t)) return { class: 'residential-like', reason: 'PTR 含动态地址池 / 接入网命名特征「' + t + '」，偏消费级线路' };
  }
  if (/\d{1,3}[-.]\d{1,3}[-.]\d{1,3}[-.]\d{1,3}/.test(h)) {
    return { class: 'residential-like', reason: 'PTR 把 IP 地址嵌进主机名，常见于接入网动态池命名（机房段也有此式，仅弱参考）' };
  }
  return { class: 'neutral', reason: 'PTR 形态无明显住宅 / 机房特征，不作参考' };
}

/* 地理字段归一化：只为计票服务（大小写 / 空白 / ASN 写法统一），
   展示值保留得票最高那一票的原文。 */
function normGeoVal(field, v) {
  if (v == null) return null;
  let s = String(v).trim();
  if (!s) return null;
  if (field === 'country') return s.toUpperCase();
  if (field === 'asn') return 'AS' + s.replace(/^AS/i, '').replace(/\s+/g, '');
  return s.toLowerCase().replace(/\s+/g, ' ');
}

/* buildConsensus：纯函数，不发请求、不读环境，只吃取证层已经拿到的结果。
   入参全部由主函数从现有变量组装，因此可以用合成数据做单元测试。
   input = {
     evidence,                 // out.evidence（{k, src, txt, grade}）
     geoBySource,              // [{id, name, geo}] 成功来源的 geo 原样
     riskEntries,              // [{source, score, scale, group, scope}]
                               //   group: 'ip' | 'asn' | 'crowd'；scope 是给人看的作用域说明
     blacklist,                // out.blacklist（可为 null）+ blacklistChecked/blacklistNotChecked
     blacklistChecked, blacklistNotChecked,
     coverage,                 // out.coverage {ok, total}
     okSourceIds,              // 本次成功的 source id 列表
     keyedExpected, keyedOk    // 密钥源应查 / 实查数（未配置时 keyedExpected=0）
   } */
/* Scamalytics 单源旧记录扣分衰减因子（v3.7.4）：记录年龄 -> 扣分保留比例。
   住宅代理征用是时变事实：动态地址几周后可能已易主/停止转售，单源旧
   记录仍全额压分会把已恢复干净的住宅长期钉在 contested 低分区（分层
   测试 45.30.66.96：28 天前单源记录压 ~20 分）。曲线：<=14 天全扣
   （近期活跃就是当前证据）；15–30 天半扣；31–90 天四分之一扣；
   >90 天保留 5%（近零，只留痕迹；>180 天本就降 info 不进计票）。
   无年龄（纯布尔标记）不衰减——没日期不等于旧。 */
function scamStaleFactor(ageDays) {
  if (ageDays == null || !isFinite(ageDays) || ageDays <= 14) return 1;
  if (ageDays <= 30) return 0.5;
  if (ageDays <= 90) return 0.25;
  return 0.05;
}
function buildConsensus(input) {
  const evidence = input.evidence || [];
  const geoBySource = input.geoBySource || [];
  const riskEntries = input.riskEntries || [];
  const coverage = input.coverage || { ok: 0, total: 0 };
  const okSourceIds = input.okSourceIds || [];

  /* ---------- 1) 属性共识：按家族计票 ---------- */
  /* claims: claim -> { families:Set, sources:[{source, family, txt}] } */
  const claims = {};
  evidence.forEach(e => {
    const claim = CLAIM_OF_KIND[e.k];
    if (!claim) return;
    const id = EVIDENCE_SRC_TO_ID[e.src] || null;
    /* 众包家族的属性类证据（如 AbuseIPDB 高置信度顺手打的 proxy 标记）
       口径是举报而非网络测量，不进属性计票，只留在 evidence 里给人看 */
    const fam = id ? familyOf(id) : 'unknown';
    if (fam === 'crowd-threat') return;
    /* v3.3 proxycheck 降级（参考源）：标尺实测其代理标签精确率约 30%
       （TP3 / FP7）、召回 50%，真阳性（Tor / Mullvad）已被 L3 名录层
       覆盖，故 proxy / vpn / tor 标记与风险分仍不计票、不进聚合。
       v3.7.7 部分复权：仅 type 分类（Hosting / Business / Residential /
       Wireless 等段级类型）进家族计票——Bage Cloud 样本 198.99.14.49
       中它是唯一说 Hosting 的源，整票扔掉导致纯正家宽误判；type 是
       地址段分类而非行为标记，与被降级的代理标签不是同一口径。 */
    if (fam === 'proxycheck' && !['hosting', 'business', 'residential', 'mobile'].includes(claim)) return;
    if (!claims[claim]) claims[claim] = { families: new Set(), sources: [] };
    claims[claim].families.add(fam);
    claims[claim].sources.push({ source: e.src, family: fam, txt: e.txt });
  });
  /* ---------- 1b) L3 名录家族注入（v3.2）：命中是名单事实，按一个家族计票 ---------- */
  const listHits = input.listHits || null;
  function addClaim(claim, fam, sourceName, txt) {
    if (!claims[claim]) claims[claim] = { families: new Set(), sources: [] };
    claims[claim].families.add(fam);
    if (!claims[claim].sources.some(s => s.source === sourceName && s.txt === txt)) {
      claims[claim].sources.push({ source: sourceName, family: fam, txt });
    }
  }
  if (listHits && listHits.hits) {
    const h = listHits.hits;
    if (h.tor) addClaim('tor', 'lists', 'Tor 官方出口名单', '该 IP 在 Tor Project 官方 bulk 出口名单中（名单事实，非模型推断）');
    if (h.vpnProvider) addClaim('vpn', 'lists', h.vpnProvider + ' 官方中继名单', '该 IP 是 ' + h.vpnProvider + ' 官方公布的中继服务器地址（厂商自证）');
    if (h.vpnRange) addClaim('vpn', 'lists', 'X4BNet 名录', '该 IP 落在 X4BNet 维护的已知 VPN 地址段内');
    if (h.datacenterRange) addClaim('hosting', 'lists', 'X4BNet 名录', '该 IP 落在 X4BNet 维护的已知机房 / 托管地址段内');
  }
  /* ---------- 1c) L1 登记 / 路由家族显性计票（v3.2） ----------
     PeeringDB 自报类型与 BGP 起源 AS 绑定成一票：类型是运营方对「起源 AS
     是什么网络」的登记自报，与 s_pdb 的 ev 是同一事实，这里在共识层再确认
     一次（Set 去重，不会双计）；RDAP 地址块名自带托管命名的同理。 */
  const regFacts = input.regFacts || null;
  if (regFacts) {
    if (regFacts.pdbType) {
      const it = String(regFacts.pdbType);
      const asnLbl = regFacts.bgpAsns && regFacts.bgpAsns.length ? 'AS' + regFacts.bgpAsns[0] : '该 ASN';
      /* ISP/cable/dsl 自报（v3.7.3）不再记 registry 家族住宅票：运营方
         类型不证明本 IP 住宅，只在 evidence 里作 grade C 弱旁证展示。
         最小改法理由：既有样本（142 proxy / 8.8.8.8 与 23 hosting）不靠
         这一票，Content/Enterprise 票保留，判定面只收窄住宅误报一侧。 */
      if (/content/i.test(it)) addClaim('hosting', 'registry', 'PeeringDB', 'PeeringDB 自报类型 ' + it + '（' + asnLbl + ' 运营方登记，登记 / 路由家族票）');
      else if (/enterprise/i.test(it)) addClaim('business', 'registry', 'PeeringDB', 'PeeringDB 自报类型 ' + it + '（' + asnLbl + ' 运营方登记，登记 / 路由家族票）');
    }
    /* RDAP 语义（v3.7）：name+remarks 地址池/托管命名，登记家族票。
       地址池登记只支持宽带倾向、不证明动态/独享；与 Layer3 isp_proxy
       冲突时由专项裁决翻转、本票进 opposing 列明。旧 regFacts 无
       rdapSemantic 时回退 name 关键词（harness 合成数据兼容）。 */
    const sem = regFacts.rdapSemantic || (regFacts.rdapName && /cloud|hosting|datacenter|data[- ]?center|\bvps\b/i.test(regFacts.rdapName) ? { hosting: 'name' } : null);
    if (sem && sem.residential) {
      addClaim('residential', 'registry', 'RDAP 注册库',
        'RDAP 登记语义含地址池命名「' + sem.residential + '」' + (regFacts.rdapName ? '（地址块 ' + regFacts.rdapName + '）' : '') + '：宽带地址池登记证据，不证明动态/独享（登记家族票）');
    }
    if (sem && sem.hosting) {
      addClaim('hosting', 'registry', 'RDAP 注册库',
        'RDAP 登记语义含托管命名「' + sem.hosting + '」' + (regFacts.rdapName ? '（地址块 ' + regFacts.rdapName + '）' : '') + '（登记家族票）');
    }
  }
  const claimSummary = {};
  Object.keys(claims).forEach(c => {
    claimSummary[c] = {
      families: Array.from(claims[c].families),
      familyCount: claims[c].families.size,
      sources: claims[c].sources
    };
  });
  /* 选主导主张：家族票最多者；同票按具体度优先 */
  let verdict = 'unknown', level = 'unknown', supporting = [], opposing = [];
  const ranked = Object.keys(claims).sort((a, b) => {
    const d = claims[b].families.size - claims[a].families.size;
    if (d) return d;
    return CLAIM_PRIORITY.indexOf(a) - CLAIM_PRIORITY.indexOf(b);
  });
  if (ranked.length) {
    verdict = ranked[0];
    const supFams = claims[verdict].families;
    supporting = claims[verdict].sources;
    /* 反方：与主导主张互斥、且有家族支持的主张，全部列明不藏 */
    Object.keys(claims).forEach(c => {
      if (c !== verdict && incompatible(c, verdict)) opposing = opposing.concat(claims[c].sources.map(s => Object.assign({ claim: c }, s)));
    });
    const oppFams = new Set(opposing.map(s => s.family));
    if (supFams.size >= 2 && oppFams.size === 0) level = 'confirmed';
    else if (supFams.size >= 1 && oppFams.size >= 1) level = 'contested';
    else if (supFams.size === 1) level = 'suspected';
    if (level === 'confirmed' && supFams.size >= 2 && oppFams.size >= 1) level = 'contested'; /* 防御：与上一行互斥，不会触发，仅表意 */
  }
  /* v3.6 专项正向证据裁决（P0-2）：组织标签（双 ISP / DSL / Fixed Line /
     ip-api 反推住宅 / PeeringDB ISP 自报）只能证明运营商画像，家族数再多
     也不证明物理部署；Layer3 isp_proxy 专项识别、IP2Location DCH 地址级
     托管标记是目标级正向证据，与组织标签冲突时后者胜出。翻转不等于
     确认：反方家族全部进 opposing 列明，定级 contested，不冒充 confirmed。
     通用库「未检出代理」从来不产生主张（见各源 ev），不与正向识别对等计票。
     Tor / VPN 厂商名单特例在后面，优先级更高，不受本条影响。 */
  let specialistNote = null;
  const claimHas = (claim, pred) => !!(claims[claim] && claims[claim].sources.some(pred));
  const flipTo = (target, note) => {
    verdict = target;
    supporting = claims[target].sources;
    opposing = [];
    Object.keys(claims).forEach(c => {
      if (c !== target && incompatible(c, target)) {
        opposing = opposing.concat(claims[c].sources.map(x => Object.assign({ claim: c }, x)));
      }
    });
    const oppF = new Set(opposing.map(x => x.family));
    level = oppF.size ? 'contested' : (claims[target].families.size >= 2 ? 'confirmed' : 'suspected');
    specialistNote = note;
  };
  if (verdict !== 'residential-proxy' && verdict !== 'tor' && verdict !== 'vpn' &&
      claimHas('residential-proxy', x => x.family === 'layer3')) {
    flipTo('residential-proxy',
      'Layer3 isp_proxy 专项识别翻转组织标签的多数票：双 ISP / DSL / Fixed Line 等标签只证明运营商画像、不证明物理部署，反方已在 opposing 列明，定级 contested 不冒充 confirmed。');
  } else if (verdict === 'hosting' && claims['proxy'] &&
      claims['proxy'].families.size >= claims['hosting'].families.size) {
    /* 代理是行为定性、hosting 是部署背景：同票时行为主张更具体
       （代理农场 23.246.184.30 实测：Layer3 hosting 一票加入后同票
       按优先级判 hosting，纯净度基底从 proxy 的 30 抬到 48，误导） */
    flipTo('proxy', '代理行为主张与机房部署主张同票：行为定性更具体，hosting 作背景列明。');
  } else if (verdict === 'residential' &&
      claimHas('hosting', x => x.family === 'ip2location' && /DCH|is_data_center/.test(x.txt))) {
    flipTo('hosting',
      'IP2Location DCH 地址级托管标记翻转组织标签的住宅多数票：ASN/组织画像不证明家庭接入，反方已在 opposing 列明，定级 contested。');
  }
  /* L3 特例（v3.3.1）：VPN 厂商官方中继名单命中（listHits.vpnProvider，
     如 Mullvad 自己公布的中继清单）与 Tor 名单同级 —— 是厂商对自家服务器
     地址的自证（名单事实），不是任何一家的情报推断：单独确认 vpn，不受
     家族计票规则约束。中继必然托管在机房里，hosting 是它的背景事实而非
     竞争缺席：重建 opposing 时把 hosting 竞争主张一并列明（hosting 与 vpn
     在 INCOMPATIBLE 里不算互斥，但属性之争里它就是对侧候选，不许静默
     吞掉 —— v3.3 线上回归 45.134.140.130 的教训：名录家族内部同时支持
     vpn（厂商名单 + VPN 段）与 hosting（机房段），计票只报了 hosting
     一侧，vpn 候选连 opposing 都没进，Mullvad 中继被判 hosting/confirmed）。
     X4BNet vpnRange 单独命中（无厂商命中）不适用本特例：社区段表是第三
     方维护、不是厂商自证，仍走家族计票。本特例排在 Tor 特例之前：两名
     单同中时 Tor 更具体，由 Tor 特例最终定案。 */
  const vpnProvider = (listHits && listHits.hits && listHits.hits.vpnProvider) || null;
  if (vpnProvider) {
    if (verdict !== 'vpn') {
      verdict = 'vpn';
      supporting = claims['vpn'] ? claims['vpn'].sources : [];
    }
    /* 无论 vpn 是特例翻案还是计票胜出，都重建 opposing：与 vpn 互斥的
       主张 + hosting 竞争主张全部列明 —— 名录家族内部冲突时，两侧候选
       必须同时出现在 supporting / opposing 里 */
    opposing = [];
    Object.keys(claims).forEach(c => {
      if (c !== 'vpn' && (incompatible(c, 'vpn') || c === 'hosting')) {
        opposing = opposing.concat(claims[c].sources.map(s => Object.assign({ claim: c }, s)));
      }
    });
    level = 'confirmed';
  }
  /* L3 特例（v3.2）：Tor 官方名单命中是 Tor Project 自己公布的出口清单，
     属于名单事实而非任何一家的情报推断 —— 单独即可确认 tor，不受
     「单源最高 suspected」的家族计票规则约束（该规则约束的是推断）。 */
  const torListHit = !!(listHits && listHits.hits && listHits.hits.tor);
  if (torListHit && verdict !== 'tor') {
    verdict = 'tor';
    supporting = claims['tor'] ? claims['tor'].sources : [];
    opposing = [];
    Object.keys(claims).forEach(c => {
      if (c !== 'tor' && incompatible(c, 'tor')) opposing = opposing.concat(claims[c].sources.map(s => Object.assign({ claim: c }, s)));
    });
  }
  if (torListHit) level = 'confirmed';
  /* 双标签（v3.7.4，v3.7.5 收紧）：mobile 是接入属性、代理转售是行为
     属性，两者可同时成立（移动出口被住宅代理网络征用，分层测试
     172.58.123.1）。verdict 只剩一个时另一属性进 tags /
     secondaryAttribute 并列呈现。文案强度必须与证据强度对齐：
     - 「代理转售」proxy-resale 只认 residential-proxy 主张且 ≥2 家族
       印证——普通 proxy 信号（某库一个标记）不证明住宅转售；
     - residential-proxy 单源降「疑似转售」proxy-resale-suspected；
     - 只有普通 proxy 主张挂弱标签「代理信号」proxy-signal。
     mobile 认定：mobile 主张有家族票，或连接类型为 mobile。 */
  const tags = [];
  /* mobile 标签来源分开记（对抗审查 1）：家族主张印证 vs 仅连接类型
     字段——后者只是单字段分类，note 必须注明来源，不得称「mobile
     证据成立」。 */
  const mobileClaimBacked = !!(claims['mobile'] && claims['mobile'].families.size >= 1);
  const mobileConnOnly = !mobileClaimBacked
    && String(input.connectionType || '').toLowerCase() === 'mobile';
  const mobileBacked = mobileClaimBacked || mobileConnOnly;
  const rpFamilies = claims['residential-proxy'] ? claims['residential-proxy'].families.size : 0;
  const proxyFamilies = claims['proxy'] ? claims['proxy'].families.size : 0;
  if ((verdict === 'residential-proxy' || verdict === 'proxy') && mobileBacked) tags.push('mobile');
  else if (verdict === 'mobile' || verdict === 'residential') {
    if (rpFamilies >= 2) tags.push('proxy-resale');
    else if (rpFamilies === 1) tags.push('proxy-resale-suspected');
    else if (proxyFamilies >= 1) tags.push('proxy-signal');
  }
  /* 非互斥并列主张（对抗审查 2）：与 verdict 不互斥、故未进 opposing
     的其他主张（如 mobile 旁的 proxy、residential 旁的 mobile）。
     level=confirmed 时若存在 tags 或这类主张，「无家族反对」是假话
     ——反对没计票不等于不存在，note 改并列口径。 */
  const coexisting = Object.keys(claims).filter(c =>
    c !== verdict && claims[c].families.size >= 1 && !incompatible(c, verdict));
  /* v3.7.7 运营商名称弱信号：org/isp/登记主体名含独立机房词
     （cloud/hosting/datacenter/data center/server(s)/vps/dedicated，
     词边界匹配——Cloudflare/Cloudy/Serverville 不触发）→ hosting 弱
     主张。它不是家族票、单独不定性；只在 verdict=residential 时
     把 confirmed 降 contested（待核）并在 purity 扣 10 分。已有
     hosting 家族证据时争议已定价，不重复扣（Bage 样本即此类：
     proxycheck Hosting 票已使 contested，名称只作旁证注明）。
     名字游戏是已知上限：改名不带词则本信号不存在，不冒充全覆盖。 */
  const NAME_HOSTING_RE = /\b(cloud|hosting|datacenter|data[\s-]center|servers?|vps|dedicated)\b/i;
  const operatorNames = [];
  const pushName = n => { const t = String(n || '').trim(); if (t && !operatorNames.includes(t)) operatorNames.push(t); };
  (input.operatorNames || []).forEach(pushName);
  geoBySource.forEach(gs => { if (gs.geo) pushName(gs.geo.org); });
  if (regFacts) { pushName(regFacts.rdapHolder); pushName(regFacts.asHolder); }
  const nameMatches = [];
  operatorNames.forEach(n => {
    const m = n.match(NAME_HOSTING_RE);
    if (m) nameMatches.push({ name: n, term: m[1] });
  });
  const hostingFamilies = claims['hosting'] ? claims['hosting'].families.size : 0;
  const nameWeakSignal = nameMatches.length ? {
    kind: 'operator-name-hosting', matches: nameMatches,
    downgraded: false, deduction: 0,
    txt: '运营商名称含机房词：' + nameMatches.map(x => x.name + '（「' + x.term + '」）').join('、')
  } : null;
  if (nameWeakSignal && verdict === 'residential' && hostingFamilies === 0) {
    nameWeakSignal.deduction = 10;
    if (level === 'confirmed') { level = 'contested'; nameWeakSignal.downgraded = true; }
  }
  /* v3.7.7 ASN 源间不一致：各源 ASN 集合 >1 → 旗标（facts.flags），
     只提示口径/登记不一致（如 Bage 的 AS26042 vs AS63150），不改
     判定不扣分——ASN 选取已由确定性优先级定死，不一致本身不证明
     属性，扣分会误伤正常多起源/转售段。 */
  const asnValues = new Set();
  const pushAsn = v => {
    if (v == null) return;
    const t = String(v).trim().toUpperCase().replace(/^AS/, '');
    if (/^\d+$/.test(t)) asnValues.add('AS' + t);
  };
  geoBySource.forEach(gs => { if (gs.geo) pushAsn(gs.geo.asn); });
  (input.asnValues || []).forEach(pushAsn);
  if (regFacts) (regFacts.bgpAsns || []).forEach(pushAsn);
  const asnMismatch = asnValues.size > 1 ? Array.from(asnValues) : null;
  const attribute = {
    verdict, level, tags, secondaryAttribute: tags[0] || null,
    weakSignals: nameWeakSignal ? [nameWeakSignal] : [],
    familiesSupporting: verdict === 'unknown' ? 0 : claims[verdict].families.size,
    familiesOpposing: new Set(opposing.map(s => s.family)).size,
    supporting, opposing,
    claims: claimSummary,
    note: level === 'suspected'
      ? '只有 1 个独立家族支持该属性，未获第二家族证实 —— 单源结论，不得按已确认展示。'
      : level === 'contested'
        ? '不同家族给出了互斥的属性证据，双方都已列明 —— 应展示为有争议，不得只取一侧。'
        : level === 'confirmed'
          ? (tags.length || coexisting.length
            ? '主属性多源确认，但另有 ' + (coexisting.length
                ? coexisting.join(' / ') + ' 主张并列（与主属性非互斥、未计入反对）'
                : '双标签（' + tags.join(' / ') + '）并列')
              + '，两个属性并列呈现，不称无反对。'
            : '≥2 个独立家族同向且无家族反对，属性结论成立。')
          : '没有任何来源给出可计票的属性证据。'
  };
  if (nameWeakSignal) {
    if (nameWeakSignal.downgraded) {
      attribute.note = '多家族同向支持住宅，但' + nameWeakSignal.txt +
        '——名称弱信号使结论降为待核（contested），不得按纯正家宽展示；名称本身不构成家族票。';
    } else if (verdict === 'residential' && hostingFamilies > 0) {
      attribute.note += ' 另有名称弱信号：' + nameWeakSignal.txt +
        '，与 hosting 家族证据同向，争议已定价，不重复扣分。';
    } else if (verdict === 'residential') {
      attribute.note += ' 另有名称弱信号：' + nameWeakSignal.txt + '，纯净度已扣 10 分。';
    } else {
      attribute.note += ' 名称弱信号：' + nameWeakSignal.txt + '（弱信号，不改变定级）。';
    }
  }
  if (specialistNote && !vpnProvider && !torListHit) attribute.note += ' ' + specialistNote;
  if (vpnProvider) {
    attribute.note = vpnProvider + ' 官方中继名单命中：该 IP 是 ' + vpnProvider + ' 官方公布的中继服务器地址（厂商自证，名单事实），单独确认 vpn，不适用单源定级规则。' +
      (attribute.familiesOpposing ? '另有 ' + attribute.familiesOpposing + ' 个家族给出机房 / 托管等竞争证据，已在 opposing 列明 —— 中继必然托管在机房，hosting 是背景事实，不改变 vpn 定性。' : '');
  }
  if (torListHit) {
    attribute.note = 'Tor 官方出口名单命中：该 IP 是 Tor Project 公布的当前出口节点（名单事实），单独确认 tor，不适用单源定级规则。' +
      (attribute.familiesOpposing ? '另有 ' + attribute.familiesOpposing + ' 个家族给出互斥属性证据，已在 opposing 列明。' : '');
  }
  if (tags.includes('mobile')) {
    /* note 按 verdict 分叉（对抗审查 1）：普通 proxy 只说代理信号，
       residential-proxy 才说转售（单源降疑似）；mobile 来源如实标注 */
    const mobileSrc = mobileConnOnly
      ? '连接类型字段为 mobile（无 mobile 家族主张印证，来源是连接类型字段）'
      : 'mobile 家族主张成立';
    attribute.note += verdict === 'proxy'
      ? ' 双标签：该出口同时是移动网络（' + mobileSrc + '）且有代理信号，两个属性并列呈现；普通代理信号不证明住宅转售。'
      : rpFamilies >= 2
        ? ' 双标签：该出口同时是移动网络（' + mobileSrc + '）且被住宅代理转售（≥2 家族印证），两个属性并列呈现。'
        : ' 双标签：该出口同时是移动网络（' + mobileSrc + '），另有单个家族的住宅代理转售记录——只作疑似转售呈现，不得按已确认转售展示。';
  }
  if (tags.includes('proxy-resale')) attribute.note += ' 双标签：主属性之外，≥2 个家族印证该出口被住宅代理转售，两个属性并列呈现。';
  if (tags.includes('proxy-resale-suspected')) attribute.note += ' 双标签：主属性之外，单个家族给出住宅代理转售记录，未获第二家族印证——只作疑似转售呈现，不得按已确认转售展示。';
  if (tags.includes('proxy-signal')) attribute.note += proxyFamilies >= 3
    ? ' 双标签：主属性之外，≥3 个家族给出普通代理信号（不证明住宅转售）——多家族印证不再是弱信号，按强代理信号呈现。'
    : ' 双标签：主属性之外，有普通代理信号（不证明住宅转售），只作弱标签呈现。';

  /* ---------- 2) 地理共识：逐字段投票（家族加权优先，票数次之） ---------- */
  const GEO_FIELDS = ['country', 'countryName', 'region', 'city', 'timezone', 'asn', 'org'];
  const geo = {};
  GEO_FIELDS.forEach(field => {
    /* tally: normVal -> { value(展示原文), sources:[], families:Set } */
    const tally = {};
    geoBySource.forEach(gs => {
      if (!gs.geo) return;
      const raw = gs.geo[field];
      const norm = normGeoVal(field, raw);
      if (norm == null) return;
      if (!tally[norm]) tally[norm] = { value: raw, sources: [], families: new Set() };
      tally[norm].sources.push(gs.name);
      tally[norm].families.add(familyOf(gs.id));
    });
    const vals = Object.keys(tally);
    if (!vals.length) { geo[field] = { value: null, reporting: 0, agreement: null, disputed: false, votes: {} }; return; }
    vals.sort((a, b) => {
      const df = tally[b].families.size - tally[a].families.size;
      if (df) return df;
      return tally[b].sources.length - tally[a].sources.length;
    });
    const win = tally[vals[0]];
    const reportingFams = new Set();
    vals.forEach(v => tally[v].families.forEach(f => reportingFams.add(f)));
    const votes = {};
    vals.forEach(v => { votes[tally[v].value] = { count: tally[v].sources.length, families: Array.from(tally[v].families), sources: tally[v].sources }; });
    geo[field] = {
      value: win.value,
      reporting: vals.reduce((n, v) => n + tally[v].sources.length, 0),
      agreement: reportingFams.size ? Math.round((win.families.size / reportingFams.size) * 100) / 100 : null,
      disputed: vals.length > 1,
      votes
    };
  });
  const geoOut = {
    fields: geo,
    note: '逐字段按家族加权投票：同一家族只算一票权重；disputed=true 表示来源间存在分歧，value 只是多数方，不是事实本身。lat/lon 不参与投票（数值型，各家本就同源），仍取首个返回源。'
  };

  /* ---------- 3) 风险共识：按作用域分组，聚合只用 IP 级 ---------- */
  const to100 = e => (e.scale && e.scale !== 100) ? Math.round(e.score * 100 / e.scale) : e.score;
  const groups = { ip: [], asn: [], crowd: [] };
  riskEntries.forEach(e => {
    if (e.score == null || isNaN(Number(e.score))) return;
    const item = { source: e.source, score: Number(e.score), scale: e.scale || 100, score100: to100(e), scope: e.scope || '', referenceOnly: !!e.referenceOnly };
    (groups[e.group] || groups.ip).push(item);
  });
  function aggOf(list) {
    if (!list.length) return { median: null, min: null, max: null, count: 0, spread: null };
    const s = list.map(x => x.score100).sort((a, b) => a - b);
    const mid = s.length % 2 ? s[(s.length - 1) / 2] : Math.round((s[s.length / 2 - 1] + s[s.length / 2]) / 2);
    return { median: mid, min: s[0], max: s[s.length - 1], count: s.length, spread: s[s.length - 1] - s[0] };
  }
  /* 参考源分数（referenceOnly，如降级后的 proxycheck）只进展示分组，
     不进任何聚合 —— 众包回退口径同样剔除它：它一个分不能定 band。 */
  const ipAgg = aggOf(groups.ip.filter(x => !x.referenceOnly));
  const crowdAgg = aggOf(groups.crowd.filter(x => !x.referenceOnly));
  const refOnlyCount = groups.ip.concat(groups.crowd).filter(x => x.referenceOnly).length;
  /* 聚合口径：有 IP 级商业分时只用它；没有时退到众包中位数并明确标注 basis，
     两种情况都不把 ASN 级分揉进来。band 只由聚合中位数决定，且当 IP 级样本
     不足 2 个时 band 标 provisional（暂定），防止单分定生死。 */
  const useIp = ipAgg.count > 0;
  const agg = useIp ? ipAgg : crowdAgg;
  const band = agg.median == null ? 'unknown'
    : agg.median >= 60 ? 'high' : agg.median >= 25 ? 'medium' : 'low';
  const risk = {
    ipLevel: groups.ip, asnLevel: groups.asn, crowdsourced: groups.crowd,
    aggregate: {
      median: agg.median, min: agg.min, max: agg.max, count: agg.count, spread: agg.spread,
      basis: useIp ? 'ip-commercial' : (crowdAgg.count ? 'crowdsourced-fallback' : 'none'),
      band,
      provisional: useIp ? ipAgg.count < 2 : true,
      note: '聚合 = ' + (useIp ? 'IP 级商业风险分' : '众包风险分（无 IP 级商业分时的回退）') +
        '的中位数，min/max/count 同时给出，离散度大时中位数不代表共识。ASN 级分（整段网络的滥用倾向）单独成组，只作背景：它再高也只能提示复核，不能单独把这个 IP 判为高风险。' +
        (refOnlyCount ? '另有 ' + refOnlyCount + ' 个参考源分数（如 proxycheck，v3.3 起降级）只展示、不进聚合。' : '')
    }
  };

  /* ---------- 4) 黑名单覆盖：查过 / 没查过，两张清单 ---------- */
  const blChecked = input.blacklistChecked || [];
  const blNotChecked = input.blacklistNotChecked || [];
  const blacklist = {
    hits: input.blacklist ? (input.blacklist.hits || 0) : 0,
    hitNames: input.blacklist && input.blacklist.names && input.blacklist.hits ? input.blacklist.names : [],
    checked: blChecked,
    notChecked: blNotChecked,
    note: blChecked.length
      ? '本次实际查了 ' + blChecked.length + ' 家黑名单 / 滥用记录源' + (input.blacklist && input.blacklist.hits ? '，命中 ' + input.blacklist.hits + ' 家。' : '，0 命中。') +
        '未查的源已在 notChecked 列明（含 Spamhaus 等 DNSBL —— 公共解析器会被其拒绝，本站不查）：0 命中只表示「查过的这几家没有」，不等于该 IP 不在任何黑名单里。'
      : '本次没有任何黑名单源成功返回，黑名单维度无数据，不得据此给出干净结论。'
  };

  /* ---------- 5) 置信度：缺源降置信，不动分数 ---------- */
  const famPresent = new Set(okSourceIds.map(id => familyOf(id)));
  /* 期望家族：无密钥侧（registry / ip-api / ipapi.is / ipwho /
     crowd-threat / lists）+ 已配置密钥源各自的家族。
     v3.3 起不含 proxycheck：它已降为参考源，失败不算家族缺席；
     它成功时其家族会经 okSourceIds 顺带进 expected（分子分母同增，中性）。 */
  const expectedFams = new Set(['registry', 'ip-api', 'ipapi.is', 'ipwho', 'crowd-threat', 'lists', 'layer3']);
  okSourceIds.forEach(id => expectedFams.add(familyOf(id)));
  (input.keyedSourceIds || []).forEach(id => expectedFams.add(familyOf(id)));
  const srcRatio = coverage.total ? coverage.ok / coverage.total : 0;
  const famRatio = expectedFams.size ? famPresent.size / expectedFams.size : 0;
  const keyedRatio = input.keyedExpected ? Math.min(1, (input.keyedOk || 0) / input.keyedExpected) : 1;
  /* 权重：来源成功率 0.5 + 家族多样性 0.3 + 密钥源到位 0.2。
     未配置任何密钥源时 keyedRatio 记 1（不因用户没买服务而扣分），
     但会单独在 notes 里提醒「商业情报缺位，属性确认上限受限」。 */
  const confScore = Math.round((0.5 * srcRatio + 0.3 * famRatio + 0.2 * keyedRatio) * 100) / 100;
  const confNotes = [];
  if (!input.keyedExpected) confNotes.push('未配置任何密钥源：ipregistry / IPQS / Scamalytics 等商业情报缺位，住宅代理这类属性最多只能到 suspected / contested，难以 confirmed。');
  else if ((input.keyedOk || 0) < input.keyedExpected) confNotes.push('部分密钥源未返回（' + (input.keyedOk || 0) + '/' + input.keyedExpected + '），置信度已下调，分数本身未动。');
  if (srcRatio < 0.6) confNotes.push('成功来源不足六成（' + coverage.ok + '/' + coverage.total + '），免费源可能被限流，本次结论按低置信处理。');
  const confidence = {
    level: confScore >= 0.75 ? 'high' : confScore >= 0.5 ? 'medium' : 'low',
    score: confScore,
    sourcesOk: coverage.ok, sourcesTotal: coverage.total,
    familiesPresent: Array.from(famPresent),
    familiesExpected: Array.from(expectedFams),
    keyedOk: input.keyedOk || 0, keyedExpected: input.keyedExpected || 0,
    notes: confNotes,
    note: '置信度只描述「这次查得有多全」，与 IP 本身干不干净无关：置信度低时应把结论读作暂定，而不是把分数调松或调紧。'
  };

  /* ---------- 6) PTR 信号：只作旁证，永不单独定性 ---------- */
  const ptrIn = input.ptr || { status: 'unknown' };
  const signals = [];
  let ptrSection;
  if (ptrIn.status === 'absent') {
    signals.push({ type: 'no-ptr', direction: 'against-residential', weight: 'weak', decisive: false, txt: '无 PTR 记录（解析器确定负答复）：消费级 ISP 线路通常带 PTR，新配的代理 / 机房地址段常缺失。仅作弱负面旁证：不进家族计票、不改变 attribute.level。' });
    ptrSection = { status: 'absent', hostname: null, classification: null, signal: 'weak-negative', decisive: false, note: ptrIn.reason || 'DoH 给出确定负答复，确认无 PTR' };
  } else if (ptrIn.status === 'present') {
    const dir = ptrIn.classification === 'residential-like' ? 'supports-residential'
      : ptrIn.classification === 'hosting-like' ? 'supports-hosting' : 'neutral';
    if (dir !== 'neutral') {
      signals.push({ type: 'ptr-pattern', direction: dir, weight: 'weak', decisive: false, txt: 'PTR 形态旁证（' + (ptrIn.reason || ptrIn.classification) + '）：弱信号，不进家族计票、不改变 attribute.level。' });
    }
    ptrSection = { status: 'present', hostname: ptrIn.hostname || null, classification: ptrIn.classification || 'neutral', signal: dir, decisive: false, reason: ptrIn.reason || null };
  } else {
    ptrSection = { status: 'unknown', hostname: null, classification: null, signal: 'none', decisive: false, note: 'PTR 查询失败 / 超时，两个 DoH 解析器都没给出确定答复：记为未知。查不到 ≠ 没有，不产生 no-ptr 信号。' };
  }
  attribute.signals = signals;
  if (signals.length) attribute.note += ' 另有 PTR 弱旁证 ' + signals.length + ' 条，见 attribute.signals（不改变定级）。';

  /* ---------- 7) L1 一手事实（v3.2）：登记 / 路由事实与矛盾旗标 ---------- */
  let factsSection = null;
  if (regFacts) {
    const flags = [];
    const geoCountry = geo.country && geo.country.value ? String(geo.country.value).toUpperCase() : null;
    if (regFacts.rdapCountry && geoCountry && regFacts.rdapCountry !== geoCountry) {
      flags.push({
        type: 'reg-geo-country-mismatch', severity: 'notice',
        txt: 'RDAP 登记国 ' + regFacts.rdapCountry + ' 与地理投票国 ' + geoCountry + ' 不一致。登记国是地址块持有者的登记地、不是使用地：跨国运营商登记国与落点国不同是常态，本旗标只作旁证；但当结论依赖 geofeed 类地理数据时，它是「地理可能被人为改写」的排查线索。'
      });
    }
    if (regFacts.rpkiStatus && /^invalid/i.test(regFacts.rpkiStatus)) {
      flags.push({
        type: 'rpki-invalid', severity: 'warning',
        txt: 'RPKI 校验为 ' + regFacts.rpkiStatus + '：该前缀的 BGP 宣告与 ROA 登记不一致（起源 AS 或前缀长度对不上），是路由层硬异常，与地址块的登记事实矛盾。'
      });
    } else if (regFacts.rpkiStatus === 'partial') {
      flags.push({
        type: 'rpki-partial', severity: 'warning',
        txt: 'RPKI 多起源校验为 partial：存在非法起源宣告（某起源的 BGP 宣告与 ROA 登记不一致），与合规/无 ROA 起源并存——非法起源不因另一起源 valid 而消失，明细见 rpki.origins。'
      });
    } else if (regFacts.rpkiStatus === 'unknown-partial') {
      flags.push({
        type: 'rpki-unknown-partial', severity: 'notice',
        txt: 'RPKI 多起源校验为 unknown-partial：已知起源 invalid，另一起源查询失败未查明——未知起源可能 valid，不冒充全 invalid，明细见 rpki.origins。'
      });
    } else if (regFacts.rpkiStatus && /notfound/i.test(regFacts.rpkiStatus)) {
      flags.push({
        type: 'rpki-notfound', severity: 'info',
        txt: '该前缀没有 ROA 登记（RPKI notfound）：大量正常网络未做 ROA，仅作背景，不作负面证据。'
      });
    }
    const rh = regFacts.routingHistory || null;
    if (rh && rh.recentOriginChange) {
      flags.push({
        type: 'routing-recent-origin-change', severity: 'notice',
        txt: '该前缀当前起源 AS' + rh.currentOrigin + ' 自 ' + String(rh.currentSince).slice(0, 10) +
          ' 才开始宣告（不足 90 天，历史起源共 ' + rh.originCount + ' 个）：地址块近期换手/重新宣告，' +
          '此前积累的信誉记录参考价值打折；本旗标不改类型判定。'
      });
    }
    if (asnMismatch) {
      flags.push({
        type: 'asn-mismatch', severity: 'notice',
        txt: '各源 ASN 不一致（' + asnMismatch.join(' / ') + '）：可能是地址段转售、登记未更新或某源口径不同。本旗标只提示复核、不改判定不扣分；ASN 选取按确定性优先级（RIPEstat 优先）。'
      });
    }
    if (nameWeakSignal) {
      flags.push({
        type: 'operator-name-hosting', severity: 'notice',
        txt: nameWeakSignal.txt + '。名称是弱信号：' +
          (nameWeakSignal.downgraded ? '已使 residential confirmed 降为待核并扣分。'
            : hostingFamilies > 0 ? '与 hosting 家族证据同向，不重复扣分。'
            : '不单独定性。')
      });
    }
    factsSection = {
      rpki: regFacts.rpkiStatus ? {
        status: regFacts.rpkiStatus, roas: regFacts.rpkiRoas != null ? regFacts.rpkiRoas : null,
        originAsn: regFacts.bgpAsns && regFacts.bgpAsns.length ? 'AS' + regFacts.bgpAsns[0] : null,
        origins: regFacts.rpkiOrigins || null,
        prefix: regFacts.bgpPrefix || null
      } : null,
      registration: {
        country: regFacts.rdapCountry || null, countrySource: regFacts.rdapCountrySource || null,
        holder: regFacts.rdapHolder || null, blockName: regFacts.rdapName || null,
        semantic: regFacts.rdapSemantic || null,
        registered: regFacts.registered || null
      },
      routing: {
        prefix: regFacts.bgpPrefix || null, originAsns: regFacts.bgpAsns || [],
        asnSource: regFacts.asnSource || null,
        asHolder: regFacts.asHolder || null, peeringdbType: regFacts.pdbType || null,
        history: rh
      },
      flags,
      note: '本节是一手登记 / 路由事实（RIR 注册库 + BGP 宣告 + RPKI 校验 + 运营方自报），不是任何商业库的推断。flags 只提示矛盾点、不自动改判：登记国≠使用国本身常见，RPKI invalid 才是路由层硬异常。'
    };
  }

  /* ---------- 8) L3 名录对质结果（v3.2） ---------- */
  const listSection = listHits ? {
    tor: !!listHits.hits.tor, vpnProvider: listHits.hits.vpnProvider || null,
    vpnRange: !!listHits.hits.vpnRange, datacenterRange: !!listHits.hits.datacenterRange,
    checked: listHits.checked || [], fetchedAt: listHits.fetchedAt || null,
    note: '名录命中是「在不在公开名单里」的事实（Tor 官方名单 / 厂商自证名单 / 社区维护段表），作为独立家族 lists 计票；未命中不证明任何事（名单永远不全），checked 列明本次真正查过的名单。'
  } : null;

  /* ---------- 9) 纯净度 purity（v3.4 Item A，校准驱动，后端计算） ----------
     公式与权重全部来自校准实测，不是拍脑袋：
     - Scamalytics 等商业风险分的类别分布重叠严重（实测 hosting 中位数 0 /
       最高 55，residential 中位数 17.5），单一风险中位数若权重过大就会把
       机房判得比住宅还干净、或把住宅误伤 —— 因此风险调整封顶约 40 分，
       且永远不主导属性基底（attributeBase），只做修正。
     - proxycheck 已在 v3.3 降级（代理标签精确率约 30%），其分数是
       referenceOnly、不进 risk.aggregate，因此也不进 purity —— 本节只读
       risk.aggregate，天然排除 proxycheck。
     - 不确定性必须向中间（50）压缩：contested / unknown 的结论证据不足，
       绝不允许产出极端分数；置信度越低、争议越大，压缩越强（见 shrink）。
     - 名录 cap 是兜底缰绳：verdict 已反映 tor/vpn 定性时 cap 不改变结果，
       但在混合/争议情形（如 verdict=residential 却命中机房段）能把分数
       拉回与名单事实相符的区间。
     - 已知局限：ISP 地址段上的商业代理出口（盲区）在数据库眼里就是住宅，
       本公式仍会给高分 —— 那是数据源盲区，不是公式能修的，需 L4 探针实测。 */
  let purity;
  {
    /* (a) 属性基底：verdict + level -> base */
    const BASE_TABLE = {
      residential: { confirmed: 88, suspected: 78, contested: 70 },
      mobile: { confirmed: 85, suspected: 76, contested: 70 },
      business: { confirmed: 68, suspected: 60, contested: 60 },
      hosting: { confirmed: 55, suspected: 50, contested: 48 },
    };
    let attributeBaseValue;
    if (verdict === 'proxy') attributeBaseValue = 30;
    else if (verdict === 'vpn') attributeBaseValue = 28;
    else if (verdict === 'residential-proxy') attributeBaseValue = 18;
    else if (verdict === 'tor') attributeBaseValue = 5;
    else if (verdict === 'unknown') attributeBaseValue = 50;
    else if (BASE_TABLE[verdict]) attributeBaseValue = BASE_TABLE[verdict][level] != null ? BASE_TABLE[verdict][level] : 50;
    else attributeBaseValue = 50; /* 未列明 verdict 的防御性回退 */

    /* (b) 风险调整：权重按聚合口径可信度分档，封顶 -40 */
    const aggP = risk.aggregate || {};
    let riskAdj = 0;
    if (aggP.median != null) {
      const w = aggP.basis === 'ip-commercial' ? 0.45 : aggP.basis === 'crowdsourced-fallback' ? 0.25 : 0;
      riskAdj = -Math.min(40, Math.round(w * aggP.median));
    }
    /* spread > 50 时不加大风险惩罚：来源分歧大说明这个中位数本身不可靠，
       加罚等于拿噪声当证据；分歧改由 (f) 的 shrink 加强来处理。 */

    /* (c) 名录 cap：命中即给分数设上限，多项取最小 */
    const lh = listSection || { tor: false, vpnProvider: null, vpnRange: false, datacenterRange: false };
    let capApplied = null;
    if (lh.tor) capApplied = capApplied == null ? 8 : Math.min(capApplied, 8);
    if (lh.vpnProvider) capApplied = capApplied == null ? 35 : Math.min(capApplied, 35);
    else if (lh.vpnRange) capApplied = capApplied == null ? 45 : Math.min(capApplied, 45);
    if (lh.datacenterRange) capApplied = capApplied == null ? 70 : Math.min(capApplied, 70);

    /* (d) 黑名单调整：只认 blacklist.hits（它本身只统计 checked 的源）；
       一家未查时无数据，不扣分 */
    const blAdj = blChecked.length === 0 ? 0 : Math.max(-36, -12 * (blacklist.hits || 0));

    /* (e) PTR 调整：弱旁证，只做小幅修正，与其「永不单独定性」定位一致 */
    let ptrAdj = 0;
    if (ptrSection.status === 'absent') ptrAdj = -3;
    else if (ptrSection.status === 'present' && ptrSection.classification === 'hosting-like') ptrAdj = -2;
    else if (ptrSection.status === 'present' && ptrSection.classification === 'residential-like') ptrAdj = 2;

    /* (e2) Scamalytics 单源旧记录扣分衰减（v3.7.4）：residential-proxy
       主张只有 scamalytics 一个家族（无印证）、且记录年龄 >14 天时，
       把这条记录造成的基底扣分按 scamStaleFactor 衰减——以加回
       (1-factor)*penalty 实现。penalty 口径：
       - verdict 在基底表且 contested、且唯一反方家族就是 scamalytics：
         penalty = confirmed 基底 - contested 基底（旧记录把定级拉成
         contested 的那部分）；还有其他反方时 contested 不全怪它，不加回。
       - verdict=residential-proxy 且仅 scamalytics 单源：penalty =
         unknown 基底 50 - 18（单源旧记录单独定性的那部分）。
       有其他家族印证（residential-proxy 家族数 >=2）不衰减；近期记录
       factor=1 不衰减；level 不改——争议如实呈现，只修压分幅度。
       Scamalytics 风险分本身是当前分，riskAdj 不衰减。 */
    let staleAdj = 0, staleInfo = null;
    {
      const scamEv = evidence.find(e => e.k === 'residentialProxy' && e.src === 'Scamalytics' && e.ageDays != null);
      const rpClaim = claims['residential-proxy'];
      const singleSource = !!(rpClaim && rpClaim.families.size === 1 && rpClaim.families.has('scamalytics'));
      if (scamEv && singleSource) {
        const factor = scamStaleFactor(scamEv.ageDays);
        let penalty = 0;
        if (BASE_TABLE[verdict] && level === 'contested'
            && attribute.familiesOpposing === 1
            && opposing.every(x => x.family === 'scamalytics')) {
          penalty = BASE_TABLE[verdict].confirmed - BASE_TABLE[verdict].contested;
        } else if (verdict === 'residential-proxy') {
          penalty = 50 - 18;
        }
        if (factor < 1 && penalty > 0) staleAdj = Math.round((1 - factor) * penalty);
        staleInfo = { ageDays: scamEv.ageDays, factor, penalty, adj: staleAdj, singleSource: true };
      }
    }

    /* (e3) 代理主张扣分（v3.7.5）：mobile 与 proxy/residential-proxy 不
       互斥，代理主张不进 opposing、level 仍 confirmed 时，基底 85 与
       「代理转售/代理信号」徽标自相矛盾。口径：verdict 为 mobile/
       residential 且存在 proxy/residential-proxy 主张、但 level 不是
       contested（contested 基底已为争议定价，不重复扣）时固定扣分——
       residential-proxy ≥3 家族 -26、2 家族 -20、单源 -12、普通
       proxy ≥3 家族 -18、2 家族 -12、单源 -8（对抗审查 3 阶梯：
       家族越多证据越硬，扣分与标签强度同步加大，2 家族维持现行）；
       Scamalytics 单源旧记录按 scamStaleFactor 同步
       衰减扣分。level 不改，争议/疑似如实呈现，只修分数与标签对齐。 */
    let proxyAdj = 0, proxyInfo = null;
    if ((verdict === 'mobile' || verdict === 'residential') && level !== 'contested'
        && (rpFamilies >= 1 || proxyFamilies >= 1)) {
      let deduction = rpFamilies >= 3 ? 26 : rpFamilies === 2 ? 20 : rpFamilies === 1 ? 12
        : proxyFamilies >= 3 ? 18 : proxyFamilies === 2 ? 12 : 8;
      const scamEv2 = evidence.find(e => e.k === 'residentialProxy' && e.src === 'Scamalytics' && e.ageDays != null);
      if (rpFamilies === 1 && claims['residential-proxy'].families.has('scamalytics') && scamEv2) {
        deduction = Math.round(deduction * scamStaleFactor(scamEv2.ageDays));
      }
      proxyAdj = -deduction;
      proxyInfo = { claim: rpFamilies >= 1 ? 'residential-proxy' : 'proxy',
        families: rpFamilies >= 1 ? rpFamilies : proxyFamilies, adj: proxyAdj };
    }

    /* (f) 不确定性 shrink：向 50 压缩 */
    const nameAdj = nameWeakSignal ? -nameWeakSignal.deduction : 0;
    const rawUnclamped = attributeBaseValue + riskAdj + blAdj + ptrAdj + staleAdj + proxyAdj + nameAdj;
    const raw = Math.max(0, Math.min(100, rawUnclamped));
    const rawCapped = capApplied != null ? Math.min(raw, capApplied) : raw;
    let factor;
    let factorReason;
    if (level === 'confirmed') {
      if (confidence.level === 'high') { factor = 1.0; factorReason = 'confirmed + 置信度 high，不压缩'; }
      else if (confidence.level === 'medium') { factor = 0.92; factorReason = 'confirmed + 置信度 medium，轻度压缩'; }
      else { factor = 0.85; factorReason = 'confirmed + 置信度 low，压缩'; }
    } else if (level === 'suspected') { factor = 0.85; factorReason = 'suspected（单家族支持），向中间压缩'; }
    else if (level === 'contested') { factor = 0.75; factorReason = 'contested（家族互斥），较强压缩'; }
    else { factor = 0.6; factorReason = 'unknown（无可计票证据），强压缩'; }
    if (aggP.spread != null && aggP.spread > 50 && factor === 1.0) {
      factor = 0.9;
      factorReason += '；风险分 spread=' + aggP.spread + ' > 50，来源分歧大，额外 shrink 至 0.9';
    }
    if (confidence.level === 'low' && level !== 'confirmed') {
      factor = Math.round(factor * 0.9 * 1000) / 1000;
      factorReason += '；置信度 low 且非 confirmed，再乘 0.9';
    }
    const shrinkReason = factorReason + '（factor=' + factor + '，preShrink=' + rawCapped + '）';
    const purityScore = Math.round(50 + (rawCapped - 50) * factor);
    const score = Math.max(0, Math.min(100, purityScore));

    const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : score >= 25 ? 'D' : 'F';
    const purityLevel = score >= 85 ? '极度纯净' : score >= 70 ? '纯净' : score >= 50 ? '一般' : score >= 25 ? '高风险' : '极高风险';
    const bandP = grade === 'A' ? 'pristine' : grade === 'B' ? 'clean' : grade === 'C' ? 'fair' : grade === 'D' ? 'risky' : 'severe';

    /* basis：一句人话主因摘要 */
    const drivers = [];
    drivers.push('属性 ' + verdict + '/' + level + ' 基底 ' + attributeBaseValue);
    if (riskAdj) drivers.push('风险中位数 ' + aggP.median + ' 调整 ' + riskAdj);
    if (capApplied != null) drivers.push('名录命中上限 ' + capApplied);
    if (blAdj) drivers.push('黑名单命中 ' + (blacklist.hits || 0) + ' 调整 ' + blAdj);
    if (ptrAdj) drivers.push('PTR 调整 ' + (ptrAdj > 0 ? '+' : '') + ptrAdj);
    if (staleAdj) drivers.push('Scamalytics 单源旧记录（' + staleInfo.ageDays + ' 天前）扣分衰减 +' + staleAdj);
    if (proxyAdj) drivers.push('代理主张（' + proxyInfo.claim + '，' + proxyInfo.families + ' 家族）未反映进定级，固定扣分 ' + proxyAdj);
    if (nameAdj) drivers.push('运营商名称含机房词弱信号扣分 ' + nameAdj);
    if (factor < 1) drivers.push('不确定性压缩 ×' + factor);
    const basis = drivers.join('；') + '。';

    purity = {
      score, grade, level: purityLevel, band: bandP, basis,
      components: {
        attributeBase: { verdict, level, value: attributeBaseValue },
        risk: { median: aggP.median != null ? aggP.median : null, spread: aggP.spread != null ? aggP.spread : null, count: aggP.count != null ? aggP.count : 0, basis: aggP.basis || 'none', adj: riskAdj },
        lists: { tor: !!lh.tor, vpnProvider: lh.vpnProvider || null, vpnRange: !!lh.vpnRange, datacenterRange: !!lh.datacenterRange, capApplied, adj: 0 },
        blacklist: { hits: blacklist.hits || 0, checkedCount: blChecked.length, adj: blAdj },
        ptr: { status: ptrSection.status, classification: ptrSection.classification != null ? ptrSection.classification : null, adj: ptrAdj },
        staleRecord: staleInfo,
        proxySignal: proxyInfo,
        operatorName: nameWeakSignal ? { matches: nameWeakSignal.matches, downgraded: nameWeakSignal.downgraded, adj: nameAdj } : null,
        shrink: { factor, preShrink: rawCapped, reason: shrinkReason }
      },
      note: 'shrink 规则：不确定性向 50 压缩 —— confirmed/high 不压缩，置信越低、定级越弱（suspected 0.85 / contested 0.75 / unknown 0.6）压缩越强，contested/unknown 因此永不产出极端分数；风险分 spread>50 时额外加强 shrink 而非加罚。已知局限：ISP 地址段上的商业代理盲区出口在数据库眼里与真住宅无异，本分仍会偏高，需 L4 探针实测才能揭穿，公式层面无法修复。'
    };
  }

  /* ---------- 10) 平台门禁 gates（v3.5 新增，纯增量） ----------
     只读上面已算好的共识结论（verdict / level / risk / blacklist /
     blChecked / confidence / listSection / purity / geo.country），
     不回头改任何一节的输出：attribute / purity 等既有字段逐字节不变。
     门禁是「风控风险推断」不是「可用性承诺」：输入里没有任何实时
     流量测量，平台真实可用性以实测模式（/api/probe）为准，前端在
     两者冲突时优先展示实测结果，本节只给先验。
     合成顺序：属性基底 → 下限（风险聚合 / 纯净度 / 黑名单 / 名录
     冲突，只升不降）→ 地区名单（不在名单内直接 high）→ 上限
     （属性 contested / 置信度 low / 共识国家 disputed 时 low 升
     mid，不给低风险）。理由按 地区 → 属性 → 名录 → 风险/纯净度 →
     黑名单 → 上限 的顺序排列，每条都写明依据的输入值，上限约 5 条。 */
  let gates;
  {
    /* 地区名单：与前端 v35/index.html 的 REGION 表逐字镜像（官方支持
       国家名单，核对日期 2026-12-05）。mode 'excl' = 除 excl 外可用；
       mode 'only' = 仅 allow 内可用（max / hulu）。改名单必须前后端同步改。 */
    const GATE_REGION = {
      openai:     { mode: 'excl', excl: ['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU', 'VE'] },
      anthropic:  { mode: 'excl', excl: ['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU'] },
      google:     { mode: 'excl', excl: ['CN', 'IR', 'KP', 'SY', 'CU'] },
      perplexity: { mode: 'excl', excl: ['CN', 'IR', 'KP', 'SY', 'CU', 'RU'] },
      copilot:    { mode: 'excl', excl: ['CN', 'IR', 'KP', 'SY', 'CU'] },
      grok:       { mode: 'excl', excl: ['CN', 'IR', 'KP', 'SY', 'CU', 'RU'] },
      midjourney: { mode: 'excl', excl: ['CN', 'IR', 'AE', 'OM', 'EG', 'RU'] },
      netflix:    { mode: 'excl', excl: ['CN', 'KP', 'RU', 'SY'] },
      disneyplus: { mode: 'excl', excl: ['CN', 'KP', 'SY'] },
      ytp:        { mode: 'excl', excl: ['CN', 'KP', 'SY', 'IR', 'CU', 'RU'] },
      max:        { mode: 'only', allow: ['US', 'AS', 'GU', 'MP', 'PR', 'VI', 'AR', 'BZ', 'BO', 'BR', 'CL', 'CO', 'CR', 'EC', 'SV', 'GT', 'GY', 'HN', 'MX', 'NI', 'PA', 'PY', 'PE', 'SR', 'UY', 'VE', 'AI', 'AG', 'AW', 'BS', 'BB', 'VG', 'KY', 'CW', 'DM', 'DO', 'GD', 'HT', 'JM', 'MS', 'KN', 'LC', 'VC', 'TT', 'TC', 'HK', 'ID', 'MY', 'PH', 'SG', 'TW', 'TH', 'AU', 'NZ', 'VN', 'BD', 'BT', 'BN', 'KH', 'FJ', 'KI', 'LA', 'MO', 'MV', 'MH', 'FM', 'MN', 'MM', 'NR', 'NP', 'PK', 'PW', 'PG', 'WS', 'SB', 'LK', 'TL', 'TO', 'TV', 'VU', 'CK', 'TK', 'AL', 'AD', 'AM', 'AT', 'BE', 'BA', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'GE', 'DE', 'GR', 'HU', 'IS', 'IE', 'IT', 'KZ', 'KG', 'LV', 'LI', 'LT', 'LU', 'MT', 'MD', 'ME', 'NL', 'MK', 'NO', 'PL', 'PT', 'RO', 'RS', 'SK', 'SI', 'ES', 'SE', 'CH', 'TJ', 'TR', 'UA', 'GB', 'IL'] },
      primevideo: { mode: 'excl', excl: ['CN', 'KP', 'SY', 'IR', 'CU'] },
      hulu:       { mode: 'only', allow: ['US', 'PR', 'VI', 'GU', 'AS', 'MP'] },
      spotify:    { mode: 'excl', excl: ['CN', 'KP', 'SY', 'IR', 'RU'] },
      tiktok:     { mode: 'excl', excl: ['CN', 'HK', 'IN', 'IR', 'KP', 'AF'] }
    };
    const GATE_REGION_ASOF = '2026-12-05';
    function gateRegionOk(key, cc) {
      const g = GATE_REGION[key];
      if (!g || !cc) return null;
      const c = String(cc).toUpperCase();
      if (g.mode === 'only') return g.allow.indexOf(c) > -1;
      return g.excl.indexOf(c) === -1;
    }
    /* 平台清单：key / name / group / class 必须与前端 AI_META / STREAM_META 的 key 完全一致 */
    const GATE_PLATFORMS = [
      { key: 'openai',     name: 'ChatGPT',        group: 'ai',        cls: 'ai-strict' },
      { key: 'anthropic',  name: 'Claude',         group: 'ai',        cls: 'ai-strict' },
      { key: 'google',     name: 'Gemini',         group: 'ai',        cls: 'ai-loose' },
      { key: 'perplexity', name: 'Perplexity',     group: 'ai',        cls: 'ai-loose' },
      { key: 'copilot',    name: 'Copilot',        group: 'ai',        cls: 'ai-loose' },
      { key: 'grok',       name: 'Grok',           group: 'ai',        cls: 'ai-mid' },
      { key: 'midjourney', name: 'Midjourney',     group: 'ai',        cls: 'ai-mid' },
      { key: 'netflix',    name: 'Netflix',        group: 'streaming', cls: 'stream-strict' },
      { key: 'ytp',        name: 'YouTube Premium', group: 'streaming', cls: 'stream-wide' },
      { key: 'disneyplus', name: 'Disney+',        group: 'streaming', cls: 'stream-strict' },
      { key: 'max',        name: 'Max',            group: 'streaming', cls: 'stream-strict' },
      { key: 'primevideo', name: 'Prime Video',    group: 'streaming', cls: 'stream-wide' },
      { key: 'hulu',       name: 'Hulu',           group: 'streaming', cls: 'stream-strict' },
      { key: 'spotify',    name: 'Spotify',        group: 'streaming', cls: 'stream-wide' },
      { key: 'tiktok',     name: 'TikTok',         group: 'streaming', cls: 'stream-strict' }
    ];
    const TIER_RANK = { low: 0, mid: 1, high: 2 };
    const RANK_TIER = ['low', 'mid', 'high'];
    const VERDICT_LABEL = {
      residential: '住宅', mobile: '移动网络', hosting: '机房', business: '企业',
      proxy: '代理', vpn: 'VPN 出口', tor: 'Tor 出口', 'residential-proxy': '住宅代理', unknown: '未知'
    };
    const ccRaw = geo && geo.country && geo.country.value != null ? String(geo.country.value).trim() : '';
    const cc = ccRaw ? ccRaw.toUpperCase() : null;
    const countryDisputed = !!(geo && geo.country && geo.country.disputed);
    const aggG = (risk && risk.aggregate) || {};
    const lhG = listSection || { tor: false, vpnProvider: null, vpnRange: false, datacenterRange: false };
    const blHits = blacklist && blacklist.hits ? blacklist.hits : 0;

    function gateFor(p) {
      const rok = gateRegionOk(p.key, cc);
      const reg = GATE_REGION[p.key];
      /* 地区理由（排第一位） */
      let regionReason = null;
      if (rok === false) {
        regionReason = reg.mode === 'only'
          ? '地区 ' + cc + ' 不在该平台官方可用名单内（名单核对 ' + GATE_REGION_ASOF + '）'
          : '地区 ' + cc + ' 在该平台官方不支持名单内（名单核对 ' + GATE_REGION_ASOF + '）';
      } else if (rok === true) {
        regionReason = reg.mode === 'only'
          ? '地区 ' + cc + ' 在官方可用名单内（' + GATE_REGION_ASOF + '）'
          : '地区 ' + cc + ' 不在已知不支持名单内（' + GATE_REGION_ASOF + '）';
      } else {
        regionReason = '未取到共识国家代码，地区支持未核对';
      }

      /* verdict=unknown 特例：证据不足不下判断；只有地区明确不支持
         时才由地区规则单独定 high（地区理由排第一）。 */
      if (verdict === 'unknown') {
        if (rok === false) {
          return { name: p.name, group: p.group, tier: 'high', reasons: [regionReason, '属性证据不足，无法判断该平台的风控风险'] };
        }
        const rs = ['属性证据不足，无法判断该平台的风控风险'];
        if (rok === null) rs.push(regionReason);
        return { name: p.name, group: p.group, tier: 'unknown', reasons: rs };
      }

      /* 1) 属性基底 */
      let tier = null;
      let attrReason = '属性共识：' + (VERDICT_LABEL[verdict] || verdict) + '（' + level + '）';
      if (verdict === 'tor' || verdict === 'residential-proxy' || verdict === 'proxy' || verdict === 'vpn') {
        tier = 'high';
      } else if (verdict === 'hosting') {
        if (p.cls === 'stream-strict') { tier = 'high'; attrReason += '——流媒体对机房出口普遍敏感'; }
        else tier = 'mid';
      } else if (verdict === 'business') {
        tier = p.cls === 'ai-loose' ? 'low' : 'mid';
      } else if (verdict === 'residential' || verdict === 'mobile') {
        tier = 'low';
      } else {
        tier = 'mid'; /* 未列明 verdict 的防御性回退：不给低、也不夸大为高 */
        attrReason = '属性共识：' + verdict + '（' + level + '），无现成基底规则，按中风险暂定';
      }

      /* 2) 下限（只升不降）；理由分桶，稍后按规定顺序拼接 */
      const listReasons = [], riskReasons = [], blReasons = [];
      const raiseTo = (floor, bucket, reason) => {
        if (tier != null && TIER_RANK[floor] > TIER_RANK[tier]) { tier = floor; bucket.push(reason); }
      };
      /* 名录事实理由：Tor / 厂商中继命中已反映在 verdict 里，这里只陈述事实 */
      if (lhG.tor) listReasons.push('命中 Tor 官方出口名单');
      if (lhG.vpnProvider) listReasons.push('命中 ' + lhG.vpnProvider + ' 官方中继名单');
      if (lhG.datacenterRange && (verdict === 'residential' || verdict === 'mobile')) {
        raiseTo('mid', listReasons, '命中机房段名录，与住宅判定冲突');
      }
      if (lhG.vpnRange && !lhG.vpnProvider && (verdict === 'residential' || verdict === 'mobile')) {
        raiseTo('mid', listReasons, '命中 VPN 段名录，与住宅判定冲突');
      }
      /* 风险聚合 / 纯净度下限 */
      if (aggG.band === 'high') {
        if (purity && purity.score != null && purity.score < 50) {
          raiseTo('high', riskReasons, 'IP 级风险聚合为高（中位数 ' + aggG.median + '），且共识纯净度仅 ' + purity.score + '（<50）');
        } else {
          raiseTo('mid', riskReasons, 'IP 级风险聚合为高（中位数 ' + aggG.median + '）');
        }
      }
      if (purity && purity.band === 'risky') {
        raiseTo('mid', riskReasons, '共识纯净度仅 ' + purity.score + '（risky）');
      } else if (purity && purity.band === 'severe') {
        raiseTo('high', riskReasons, '共识纯净度仅 ' + purity.score + '（severe）');
      }
      /* 黑名单下限：一家未查（blChecked 为空）时 hits 无数据，不作依据 */
      if (blChecked.length > 0) {
        if (blHits >= 2) raiseTo('high', blReasons, '命中黑名单 ' + blHits + ' 家');
        else if (blHits === 1) {
          if (p.cls === 'stream-strict') raiseTo('high', blReasons, '命中黑名单 1 家——流媒体平台普遍订阅同类黑名单');
          else raiseTo('mid', blReasons, '命中黑名单 1 家');
        }
      }

      /* 3) 地区：不支持 → 直接 high（覆盖）；支持 → 只加事实理由；
         未核对 → 不给低（low 升 mid，理由即地区未核对本身）。 */
      const capReasons = [];
      if (rok === false) tier = 'high';
      if (rok === null && tier === 'low') tier = 'mid';

      /* 4) 上限：证据有分歧 / 置信度低 / 国家有分歧时，low 一律升 mid；
         每条上限只在它真正改变 tier 时才写进理由。 */
      if (level === 'contested' && tier === 'low') { tier = 'mid'; capReasons.push('属性证据存在分歧（contested），不给低风险'); }
      if (confidence && confidence.level === 'low' && tier === 'low') { tier = 'mid'; capReasons.push('本次查询置信度低，结论暂定，不给低风险'); }
      if (countryDisputed && tier === 'low') { tier = 'mid'; capReasons.push('共识国家存在来源分歧，地区判断暂定'); }

      const reasons = [];
      if (regionReason) reasons.push(regionReason);
      reasons.push(attrReason);
      listReasons.forEach(r => reasons.push(r));
      riskReasons.forEach(r => reasons.push(r));
      blReasons.forEach(r => reasons.push(r));
      capReasons.forEach(r => reasons.push(r));
      return { name: p.name, group: p.group, tier, reasons: reasons.slice(0, 5) };
    }

    const platforms = {};
    GATE_PLATFORMS.forEach(p => { platforms[p.key] = gateFor(p); });
    gates = {
      version: 1,
      regionAsOf: GATE_REGION_ASOF,
      note: '门禁是风控风险推断（低 / 中 / 高），不是可用性承诺：输入只有共识层的属性 / 纯净度 / 风险聚合 / 名录 / 地区名单，没有任何实时流量测量。实测模式（/api/probe）的结果在前端优先于本门禁展示。',
      platforms
    };
  }

  /* L2 仲裁槽位：buildConsensus 是纯函数不发请求，槽位由主函数在
     共识建成后按触发条件填充（见 globalpingArbitrate）。 */
  geoOut.arbitration = null;
  /* v3.3 探针抽查槽位：同样由主函数在共识建成后填充（见
     globalpingSpotCheck）；与仲裁互斥，同一次查询最多跑一个。 */
  geoOut.probeCheck = null;

  return { version: '1.5', attribute, geo: geoOut, risk, blacklist, confidence, ptr: ptrSection, facts: factsSection, listHits: listSection, purity, gates };
}

/* ---------------- 主函数 ---------------- */
module.exports = async function (req, res) {
  const started = Date.now();
  const q = (req.query && req.query.ip) || '';
  const xff = String((req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) || '').split(',')[0].trim();
  const ip = String(q || xff).trim().replace(/^\[|\]$/, '');
  const explicit = !!String(q || '').trim();          /* 显式 ?ip= 才允许被缓存 */
  const deep = String((req.query && req.query.deep) || '') === '1';  /* ?deep=1：放宽 L2 仲裁触发门槛 */
  /* 缓存键带 apiVersion：旧版（含 v3.7.1 前 country=null 的旧响应）键不同、
     自然不命中；以后每次升 V 都自动换键，不用手动清缓存。 */
  const cacheKey = V + ':' + ip + (deep ? ':deep' : '');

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
    const hit = cacheGet(cacheKey);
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
  const pRd = s_rdap(ip).catch(e => ({ __err: 'RDAP: ' + e.message }));
  const pNet = s_ripenet(ip).catch(e => ({ __err: 'RIPEstat BGP: ' + e.message }));
  const pPtr = s_ptr(ip).catch(e => ({ __err: 'rDNS: ' + e.message }));
  const pSfs = s_sfs(ip).catch(e => ({ __err: 'StopForumSpam: ' + e.message }));
  const pL3 = s_layer3(ip).catch(e => ({ __err: 'Layer3 Intel: ' + e.message }));
  const pSh = s_shodan(ip).catch(e => ({ __err: 'Shodan InternetDB: ' + e.message }));
  /* L3 名录与所有来源并行预热（命中内存缓存时近乎零成本） */
  const pLists = getLists().catch(() => null);

  function asnFrom(r) {
    if (!r || r.__err) return null;
    if (r.fields && r.fields.asn) return String(r.fields.asn).replace(/^AS/i, '');
    if (r.facts && r.facts.bgpAsns && r.facts.bgpAsns[0]) return String(r.facts.bgpAsns[0]).replace(/^AS/i, '');
    return null;
  }
  /* ASN 确定性选取（v3.7.3）：请求仍全部并发，但决策按固定优先级等
     结果——RIPEstat network-info 第一（与前缀同源同口径），回退
     ip-api → ipapi.is → proxycheck → ipwho。旧版五源竞速谁先回用谁，
     源间 ASN 不一致时 RPKI/PeeringDB 口径随响应顺序跳变。 */
  const netR = await pNet;
  const bgpAsns = (netR && !netR.__err && netR.facts && netR.facts.bgpAsns) || [];
  let asnPick = pickDeterministicAsn([{ source: 'RIPEstat BGP', asn: bgpAsns[0] }]);
  if (!asnPick.asn) {
    const iaR = await pIa;
    asnPick = pickDeterministicAsn([{ source: 'ip-api', asn: asnFrom(iaR) }]);
    if (!asnPick.asn) {
      const iisR = await pIis;
      asnPick = pickDeterministicAsn([{ source: 'ipapi.is', asn: asnFrom(iisR) }]);
      if (!asnPick.asn) {
        const pcR = await pPc;
        asnPick = pickDeterministicAsn([{ source: 'proxycheck.io', asn: asnFrom(pcR) }]);
        if (!asnPick.asn) {
          const whR = await pWh;
          asnPick = pickDeterministicAsn([{ source: 'ipwho.is', asn: asnFrom(whR) }]);
        }
      }
    }
  }
  const asn = asnPick.asn;
  const asnSource = asnPick.source;
  const prefix = (netR && !netR.__err && netR.facts && netR.facts.bgpPrefix) || null;
  /* 多起源全部保留逐个查 RPKI；非 RIPEstat 回退 ASN 时只查该 ASN */
  const rpkiAsns = bgpAsns.length ? bgpAsns : (asn ? [asn] : []);
  const [rpki, pdb] = await Promise.all([
    (rpkiAsns.length && prefix) ? s_rpki_multi(rpkiAsns, prefix).catch(e => ({ __err: 'RIPEstat RPKI: ' + e.message })) : Promise.resolve({ __err: '未取得 ASN / 前缀，已跳过' }),
    asn ? s_pdb(asn).catch(e => ({ __err: 'PeeringDB: ' + e.message })) : Promise.resolve({ __err: '未取得 ASN，已跳过' })
  ]);
  const [pc, ia, iis, wh, rd, net, ptr, sfs, l3, sh] = await Promise.all([pPc, pIa, pIis, pWh, pRd, pNet, pPtr, pSfs, pL3, pSh]);

  /* 可选的密钥来源 */
  const opt = [];
  const tasks = [];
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
    notes.push('未配置任何密钥来源（ipregistry / AbuseIPDB / IPQualityScore / IP2Location.io / Scamalytics / GreyNoise）。' +
      '配置对应环境变量后会自动启用；未配置时这些项在页面上标为「未配置」，不会伪造数据。');
  }

  /* ---------- 汇总 ---------- */
  const all = [pc, ia, iis, wh, rd, net, rpki, pdb, l3, sh].concat(opt);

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
      const evItem = { k: e.k, src: r.name, txt: e.txt, grade: e.grade || 'C' };
      if (e.ageDays != null) evItem.ageDays = e.ageDays; /* 结构化年龄供共识层衰减（v3.7.4） */
      out.evidence.push(evItem);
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

  /* 逐源登记（保持顺序稳定）。每个源只登记一次：失败源也只进这一份
     （旧版先在 all 里以 id:null 登记失败源、named 再登记一次，RDAP /
     PeeringDB 失败时 sources 出现两份、coverage 虚高，v3.7.1 清掉）。 */
  const named = [[pc, 'proxycheck', 'proxycheck.io', 'type'], [ia, 'ipapi', 'ip-api', 'type'], [iis, 'ipapis', 'ipapi.is', 'type'],
    [wh, 'who', 'ipwho.is', 'type'], [rd, 'rdap', 'RDAP 注册库', 'reg'],
    [net, 'ripe', 'RIPEstat BGP', 'reg'], [rpki, 'rpki', 'RIPEstat RPKI', 'reg'],
    [pdb, 'pdb', 'PeeringDB', 'type'], [sfs, 'sfs', 'StopForumSpam', 'risk'],
    [l3, 'layer3', 'Layer3 Intel', 'type'], [sh, 'shodan', 'Shodan InternetDB', 'type']];
  const OPT_META = { ipregistry: ['ipregistry', 'type'], abuseipdb: ['AbuseIPDB', 'risk'],
    ipqs: ['IPQualityScore', 'type'], ip2location: ['IP2Location.io', 'type'],
    scamalytics: ['Scamalytics', 'risk'], greynoise: ['GreyNoise', 'risk'] };
  tasks.forEach((t, i) => {
    const o = opt[i];
    if (!o) return;
    if (o.__err) {
      const id = Object.keys(OPT_META).find(k => OPT_META[k][0] === t[0]) || null;
      named.push([o, id, t[0], id ? OPT_META[id][1] : 'other']);
    } else named.push([o, o.id, o.name, o.group]);
  });

  named.forEach(([r, id, name, group]) => {
    if (!r) return;
    if (r.__err) { errors.push(r.__err); out.sources.push({ id, name, group, ok: false, keyless: !OPT_META[id], say: r.__err }); return; }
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

  /* ---------- L3 名录对质登记（v3.2） ---------- */
  const listsData = await pLists;
  const membership = listsData ? listMembership(ip, listsData) : null;
  if (membership) {
    const h = membership.hits;
    const hitTxt = [];
    if (h.tor) hitTxt.push('Tor 官方名单命中');
    if (h.vpnProvider) hitTxt.push(h.vpnProvider + ' 官方中继名单命中');
    if (h.vpnRange) hitTxt.push('X4BNet VPN 段命中');
    if (h.datacenterRange) hitTxt.push('X4BNet 机房段命中');
    out.sources.push({
      id: 'lists', name: '公开名录对质', group: 'lists', ok: true, keyless: true,
      say: '查过 ' + membership.checked.length + ' 张名单（' + membership.checked.join('、') + '）；' +
        (hitTxt.length ? '命中：' + hitTxt.join('；') : '均未命中（未命中不证明干净，名单永远不全）'),
      fields: { tor: h.tor, vpnProvider: h.vpnProvider, vpnRange: h.vpnRange, datacenterRange: h.datacenterRange, checked: membership.checked, fetchedAt: membership.fetchedAt }
    });
    /* 只有命中进 evidence（未命中什么都不证明）；家族归属见 SOURCE_FAMILIES 的 lists */
    if (h.tor) out.evidence.push({ k: 'tor', src: 'Tor 官方出口名单', grade: 'A', txt: '该 IP 在 Tor Project 官方 bulk 出口名单中（名单事实，非模型推断）' });
    if (h.vpnProvider) out.evidence.push({ k: 'vpn', src: 'Mullvad 官方中继名单', grade: 'A', txt: '该 IP 是 Mullvad 官方公布的中继服务器地址（厂商自证）' });
    if (h.vpnRange) out.evidence.push({ k: 'vpn', src: 'X4BNet 名录', grade: 'B', txt: '该 IP 落在 X4BNet 维护的已知 VPN 地址段内' });
    if (h.datacenterRange) out.evidence.push({ k: 'hosting', src: 'X4BNet 名录', grade: 'B', txt: '该 IP 落在 X4BNet 维护的已知机房 / 托管地址段内' });
  } else {
    out.sources.push({ id: 'lists', name: '公开名录对质', group: 'lists', ok: false, keyless: true, say: '名录拉取失败且无缓存，本次未查（整层降级，不影响其它结论）' });
  }

  all.concat([ptr]).forEach(absorb);
  /* asHolder 原由 RIPEstat AS 概览提供（v3.7.1 已删该源）：改取 PeeringDB
     网络名、其次 RDAP 登记主体，供 PTR 运营方形态匹配与共识 routing 展示 */
  if (!out.facts.asHolder) {
    out.facts.asHolder = (pdb && !pdb.__err && pdb.pdb && pdb.pdb.name) ||
      (rd && !rd.__err && rd.facts && rd.facts.rdapHolder) || null;
  }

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
      add('AbuseIPDB · 滥用置信度 ≥25', Number(aip.fields.effectiveScore != null ? aip.fields.effectiveScore : aip.fields.abuseConfidenceScore) >= 25);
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

  /* ---------- PTR 证据化（v3.1）：有 / 无 / 查不到，三态分开 ---------- */
  let ptrInfo = { status: 'unknown', hostname: null, classification: null, reason: null };
  if (ptr && !ptr.__err) {
    if (ptr.ptr) {
      const pc2 = classifyPtr(ptr.ptr, { operators: [out.geo.org, out.facts.asHolder, out.facts.rdapHolder] });
      ptrInfo = { status: 'present', hostname: ptr.ptr, classification: pc2.class, reason: pc2.reason };
      out.evidence.push({
        k: pc2.class === 'hosting-like' ? 'ptrHosting' : pc2.class === 'residential-like' ? 'ptrResidential' : 'info',
        src: 'rDNS (DoH)', grade: 'C',
        txt: 'PTR ' + ptr.ptr + '：' + pc2.reason + '（弱信号，仅作旁证，不单独定性）'
      });
    } else {
      ptrInfo = { status: 'absent', hostname: null, classification: null, reason: 'DoH 解析器给出确定负答复（Status 0 / 3），该地址无 PTR 记录' };
      out.evidence.push({ k: 'noPtr', src: 'rDNS (DoH)', grade: 'C', txt: '无 PTR 记录（DoH 确认）：消费级 ISP 线路通常带 PTR，新配的代理 / 机房地址段常缺失 —— 弱负面信号，不单独定性' });
    }
  }
  /* ptr.__err（两个解析器都失败 / 超时）时 ptrInfo 保持 unknown：查不到 ≠ 没有，不产生 noPtr 证据 */

  /* ---------- 共识层（v3.1 新增 out.consensus；旧字段一律不变） ---------- */
  const riskEntries = [];
  if (pc && !pc.__err && pc.risk && pc.risk.score != null) {
    riskEntries.push({ source: 'proxycheck.io', score: pc.risk.score, scale: 100, group: 'crowd', referenceOnly: true, scope: '众包 + 自有情报（v3.3 起参考源：只展示，不进共识聚合）' });
  }
  if (iis && !iis.__err) {
    (iis.risks || []).forEach(r => riskEntries.push({ source: r.name, score: r.score, scale: 100, group: 'asn', scope: 'ASN 级 · 整段网络的滥用倾向，不是这个 IP 的分' }));
  }
  opt.forEach(o => {
    if (!o || o.__err || !o.risk || o.risk.score == null) return;
    if (o.id === 'ipqs') riskEntries.push({ source: o.name, score: o.risk.score, scale: 100, group: 'ip', scope: 'IP 级 · 商业情报' });
    else if (o.id === 'scamalytics') riskEntries.push({ source: o.name, score: o.risk.score, scale: 100, group: 'ip', scope: 'IP 级 · 商业情报' });
    else if (o.id === 'ip2location') riskEntries.push({ source: o.name, score: o.risk.score, scale: 99, group: 'ip', scope: 'IP 级 · 商业情报（原始 /99，聚合时换算 /100）' });
    else if (o.id === 'abuseipdb') riskEntries.push({ source: o.name, score: o.risk.score, scale: 100, group: 'crowd', scope: 'IP 级 · 众包举报' });
  });
  const blChecked = out.blacklist && out.blacklist.lists ? out.blacklist.lists.map(l => l.name) : [];
  const blCandidates = ['StopForumSpam', 'ipapi.is · is_abuser', 'Scamalytics · 外部黑名单', 'AbuseIPDB · 滥用置信度 ≥25', 'ipregistry · 滥用 / 威胁标记', 'Spamhaus 等 DNSBL（本站不查）'];
  /* L1 一手事实组装（v3.2）：只搬运已取到的登记 / 路由字段，不新发请求 */
  const regFacts = {
    rpkiStatus: (rpki && !rpki.__err && rpki.fields) ? rpki.fields.status : null,
    rpkiRoas: (rpki && !rpki.__err && rpki.fields) ? rpki.fields.roas : null,
    rpkiOrigins: (rpki && !rpki.__err && rpki.fields) ? (rpki.fields.origins || null) : null,
    asnSource,
    rdapCountry: (rd && !rd.__err && rd.facts) ? rd.facts.rdapCountry : null,
    rdapCountrySource: (rd && !rd.__err && rd.fields) ? rd.fields.countrySource : null,
    rdapName: (rd && !rd.__err && rd.facts) ? rd.facts.rdapName : null,
    rdapSemantic: (rd && !rd.__err && rd.facts) ? rd.facts.rdapSemantic : null,
    rdapHolder: (rd && !rd.__err && rd.facts) ? rd.facts.rdapHolder : null,
    registered: (rd && !rd.__err && rd.facts) ? rd.facts.registered : null,
    bgpPrefix: (net && !net.__err && net.facts) ? net.facts.bgpPrefix : null,
    bgpAsns: (net && !net.__err && net.facts) ? (net.facts.bgpAsns || []).map(String) : [],
    asHolder: (pdb && !pdb.__err && pdb.pdb && pdb.pdb.name) || (rd && !rd.__err && rd.facts && rd.facts.rdapHolder) || null,
    pdbType: (pdb && !pdb.__err && pdb.facts) ? pdb.facts.pdbType : null
  };
  /* v3.7.7 运营商名与各源 ASN 收集（弱信号/旗标用，只搬运已取字段） */
  const operatorNames = [];
  const asnValues = [];
  all.forEach(r => {
    if (!r || r.__err) return;
    const f = r.fields || {};
    [f.org, f.isp, f.provider, f.company_name, f.connection_organization, f.asn_org, f.organization]
      .forEach(n => { if (n && !operatorNames.includes(String(n))) operatorNames.push(String(n)); });
    if (f.asn) asnValues.push(String(f.asn));
    if (r.geo && r.geo.org && !operatorNames.includes(String(r.geo.org))) operatorNames.push(String(r.geo.org));
    if (r.geo && r.geo.asn) asnValues.push(String(r.geo.asn));
  });
  if (out.facts.rdapHolder) operatorNames.push(String(out.facts.rdapHolder));
  if (out.facts.asHolder) operatorNames.push(String(out.facts.asHolder));
  const consensusArgs = {
    operatorNames, asnValues,
    evidence: out.evidence,
    geoBySource: all.filter(r => r && !r.__err && r.geo).map(r => ({ id: r.id, name: r.name, geo: r.geo })),
    riskEntries,
    blacklist: out.blacklist,
    blacklistChecked: blChecked,
    blacklistNotChecked: blCandidates.filter(n => !blChecked.includes(n)),
    /* 共识内部覆盖度剔除 proxycheck（v3.3 参考源：它失败不降置信度）。
       out.coverage 本身不变 —— 那是给前端看的全部来源口径；
       proxycheck 在 out.sources 里恒有一条，故 total 恒减 1。 */
    coverage: { ok: out.coverage.ok - (pc && !pc.__err ? 1 : 0), total: out.coverage.total - 1 },
    okSourceIds: out.sources.filter(s => s.ok && s.id).map(s => s.id),
    keyedExpected: tasks.length,
    keyedOk: opt.filter(o => o && !o.__err).length,
    keyedSourceIds: opt.filter(o => o && !o.__err).map(o => o.id),
    ptr: ptrInfo,
    connectionType: out.facts.ipregistryType || null,
    listHits: membership,
    regFacts
  };
  out.consensus = buildConsensus(consensusArgs);
  /* routing-history 条件查询（v3.7）：只在类型存疑/冲突时查，控制延迟与
     RIPEstat 负载；拿到后重建共识（纯函数）把旗标进 facts，不改判定逻辑。
     失败整源降级：不登记来源、不影响已有结论。 */
  if (prefix && asn && out.consensus.attribute.level !== 'confirmed') {
    const rh = await s_routing_history(prefix, asn).catch(() => null);
    if (rh) {
      regFacts.routingHistory = rh.facts.routingHistory;
      out.sources.push({ id: 'ripehist', name: rh.name, group: 'reg', ok: true, keyless: true, ms: null, say: rh.say, score: null, fields: rh.fields });
      out.coverage = { ok: out.coverage.ok + 1, total: out.coverage.total + 1 };
      out.intel.sources.push({ id: 'ripehist', name: rh.name, fields: Object.keys(rh.fields || {}) });
      consensusArgs.coverage = { ok: out.coverage.ok - (pc && !pc.__err ? 1 : 0), total: out.coverage.total - 1 };
      consensusArgs.okSourceIds = out.sources.filter(x => x.ok && x.id).map(x => x.id);
      out.consensus = buildConsensus(consensusArgs);
    }
  }
  /* 地理改用共识投票值覆盖 v3.0 的「先到先得」（out.geo 字段形状不变，
     分歧明细在 consensus.geo.fields 里逐项列明） */
  Object.keys(out.consensus.geo.fields).forEach(k => {
    const f = out.consensus.geo.fields[k];
    if (f && f.value != null) out.geo[k] = f.value;
  });
  notes.push('v3.1 起新增 consensus 共识层：属性按独立家族计票（单源最高 suspected）、地理逐字段投票、风险按 IP 级 / ASN 级 / 众包分组、黑名单列明查过与未查、PTR（含无 PTR）作弱旁证。旧前端不读 consensus 时，行为与 v3.0 一致。');
  notes.push('v3.2 五层升级：consensus.facts 进一手登记 / 路由事实（RPKI / RDAP 登记国 / BGP / PeeringDB）与矛盾旗标；consensus.listHits 为公开名录对质（Tor 官方名单命中可单独确认 tor）；地理有分歧时 consensus.geo.arbitration 给出 Globalping 延迟物理仲裁（?deep=1 放宽触发）。');
  notes.push('v3.3：proxycheck 代理标签降为参考源（标尺实测精确率约 30%）：proxy/vpn/tor 标记与风险分不进计票/聚合，失败不降置信度；v3.7.7 起其 type 分类（Hosting/Business/Residential/Wireless）进家族计票；地理无家族级分歧时新增 Globalping 探针抽查（consensus.geo.probeCheck），与仲裁互斥，同一次查询最多一次探针测量。');
  notes.push('v3.6：新增 Layer3 Intel 专项源（免费无密钥）：isp_proxy 正向识别进伪家宽计票并压过组织标签，residential 分类只作弱旁证不进计票，risk 分不进聚合防重复扣分，同 /24 proxy_map 只作邻居背景；IP2Location usage_type=DCH 补为托管证据。');
  notes.push('v3.7.6 原生时有时无根治：rdap.org 跳转限流（实测 35% 429）改 IANA bootstrap 直连 RIR、rdap.org 末位兜底、三试退避；登记缓存 7 天 stale 兜底标明年龄。');
  notes.push('v3.7.5 外部批评四条全修：转售标签只认 residential-proxy 多家族印证（单源疑似、普通 proxy 弱标签），代理主张未反映进定级时纯净度固定扣分；多起源 RPKI 聚合四值（partial 不掩盖非法起源、unknown-partial 不冒充全 invalid）；PeeringDB 严格排序选记录。');
  notes.push('v3.7.4 分层测试两项：mobile 与代理转售并存双标签（attribute.tags）；Scamalytics 单源旧记录（>14 天）纯净度扣分按年龄衰减，有印证不衰减。');
  notes.push('v3.7.3 外部批评五条全修：RDAP label 只认国家名（CA 州代码不误判加拿大）、两字母过 ISO 白名单；AbuseIPDB 未来/无效日期不计近期；ASN 确定性选取（RIPEstat 优先）+ 多起源 RPKI；Scamalytics 日期异常不当当前证据；PeeringDB 精确选记录、ISP 自报降弱旁证不计票。');
  notes.push('v3.7.2 原生判定稳定性：缓存键含 apiVersion（旧版缓存自然失效）；RDAP 超时/5xx 重试一次；RDAP 失败的响应不缓存，防原生待核被粘住。');
  notes.push('v3.7.1 源精简：删除 IPinfo / ip.sb / RIPEstat AS 概览 / AlienVault OTX（重复或不参与判定），sources 失败重复登记已清，coverage 为真实源数；地理家族改 ipwho 单源。');
  notes.push('v3.7.1：ARIN 登记国补提取——顶层无 country 时取登记主体地址国家（countrySource=rdap-entity-address），美国段 IP 原生判定可实判。');
  notes.push('v3.7：新增 Shodan InternetDB 部署指纹源（404 未收录不反推家宽）；RDAP 地址池/托管语义进登记家族票；类型存疑时条件查 RIPEstat 路由历史，近期换起源出旗标；Scamalytics 带日期住宅代理记录按新近程度加权；AbuseIPDB 举报类别与时间衰减。');
  notes.push('v3.5：consensus 新增 gates 平台门禁（纯增量，其余字段不变）：只读共识层的属性 / 纯净度 / 风险聚合 / 黑名单 / 名录 / 地区名单（官方支持国家名单，核对 2026-12-05），给 15 个 AI / 流媒体平台一个风控风险推断（低 / 中 / 高）并逐条写明依据；门禁不是可用性承诺——没有任何实时流量测量输入，实测模式（/api/probe）的结果优先于门禁展示。');

  /* ---------- L2 物理仲裁（v3.2）+ L2b 探针抽查（v3.3） ----------
     v3.3 触发口径收紧：仲裁只处理「家族级分歧」（nonUnanimous：城市 /
     国家的家族一致率 < 1）；原始 disputed 里同家族内部的字符串异写
     （如 New York / New York City 同城异写）不是
     家族间分歧，不再触发 12 秒仲裁，改归抽查；?deep=1 仍放宽到原始
     disputed（v3.2 里 deep 子句被 disputed 包含、实际无作用，v3.3 起
     它才真正改变触发面）。仲裁机制本身（候选 / 赢家规则 / 预算 /
     输出形状）与 v3.2 一致，未动。 */
  {
    const cf = (out.consensus.geo && out.consensus.geo.fields) || {};
    const cityF = cf.city || {}, countryF = cf.country || {};
    const disputed = !!(cityF.disputed || countryF.disputed);
    const nonUnanimous = (cityF.agreement != null && cityF.agreement < 1) || (countryF.agreement != null && countryF.agreement < 1);
    let arbRan = false;
    if (nonUnanimous || (deep && disputed)) {
      const candCities = Object.keys(cityF.votes || {}).slice(0, 2).map(v => {
        const gs = all.filter(r => r && !r.__err && r.geo && r.geo.city === v)[0];
        return { city: v, country: (gs && gs.geo && gs.geo.country) || countryF.value || null };
      }).filter(c => c.city)
        /* 「New York」与「New York City」是同一城市的字符串变体，不是分歧：
           两者同时入围时去掉带 City 后缀的那个，不浪费探针名额 */
        .filter((c, i, arr) => !arr.some((o, j) => j !== i && c.city.toLowerCase() === (o.city + ' city').toLowerCase()));
      if (candCities.length) {
        arbRan = true;
        const arb = await globalpingArbitrate(ip, candCities).catch(() => null);
        if (arb) out.consensus.geo.arbitration = arb;
      }
    }
    /* ---------- L2b 探针抽查（v3.3）：无家族级分歧时的轻量抽查 ----------
       门槛：本次没跑仲裁 + 显式 ?ip= 查询（自查不跑，不为每个访客
       烧 Globalping 配额）+ 有共识城市。结果随 body 进既有 5 分钟
       缓存（cacheKey 不变），重复查询不重复花配额。 */
    if (!arbRan && explicit && !nonUnanimous && cityF.value) {
      const pc = await globalpingSpotCheck(ip, {
        city: cityF.value, country: countryF.value || null,
        lat: out.geo.lat != null && isFinite(Number(out.geo.lat)) ? Number(out.geo.lat) : null,
        lon: out.geo.lon != null && isFinite(Number(out.geo.lon)) ? Number(out.geo.lon) : null
      }).catch(() => null);
      if (pc) {
        out.consensus.geo.probeCheck = pc;
        const flag = probeGeoFlag(pc);
        if (flag) {
          if (!out.consensus.facts) out.consensus.facts = { rpki: null, registration: {}, routing: {}, flags: [], note: '' };
          if (!Array.isArray(out.consensus.facts.flags)) out.consensus.facts.flags = [];
          out.consensus.facts.flags.push(flag);
        }
      }
    }
  }

  const body = JSON.stringify(out);
  /* 只留「查干净」的响应：后端整体成功、来源够（未 degraded）、且 RDAP
     拿到登记事实。残缺响应缓存下来，5 分钟内每个人都会看到残缺结论——
     RDAP 偶发超时时「原生待核」正是这样被粘住的。CDN 头同理：不进内存
     缓存的响应也把 s-maxage 降为 no-store，边缘不再留旧结论。 */
  const rdapOk = !!(rd && !rd.__err);
  if (explicit && out.ok && !out.degraded && rdapOk) {
    cacheSet(cacheKey, body);
    res.setHeader('x-ondvv-cache', 'MISS');
  } else if (explicit) {
    res.setHeader('cache-control', 'no-store');
    res.setHeader('x-ondvv-cache', 'BYPASS');
  }

  res.statusCode = 200;
  return res.end(body);
};

/* 测试钩子（本地 harness 用；handler 本身与导出签名不变） */
module.exports.ptrName = ptrName;
module.exports.classifyPtr = classifyPtr;
module.exports.buildConsensus = buildConsensus;
module.exports.scamStaleFactor = scamStaleFactor;
module.exports.s_layer3 = s_layer3;
module.exports.s_shodan = s_shodan;
module.exports.s_scamalytics = s_scamalytics;
module.exports.s_abuseipdb = s_abuseipdb;
module.exports.classifyRdapSemantic = classifyRdapSemantic;
module.exports.parseRoutingHistory = parseRoutingHistory;
module.exports.summarizeAbuseReports = summarizeAbuseReports;
module.exports.vcardCountry = vcardCountry;
module.exports.pickDeterministicAsn = pickDeterministicAsn;
module.exports.aggregateRpki = aggregateRpki;
module.exports.s_rpki_multi = s_rpki_multi;
module.exports.selectPdbRecord = selectPdbRecord;
module.exports.s_pdb = s_pdb;
module.exports.SOURCE_FAMILIES = SOURCE_FAMILIES;
module.exports.parseCidr4 = parseCidr4;
module.exports.inRanges4 = inRanges4;
module.exports.parseCidr6 = parseCidr6;
module.exports.inRanges6 = inRanges6;
module.exports.listMembership = listMembership;
module.exports.globalpingArbitrate = globalpingArbitrate;
module.exports.globalpingSpotCheck = globalpingSpotCheck;
module.exports.probeGeoFlag = probeGeoFlag;
module.exports.haversineKm = haversineKm;
module.exports.s_rdap = s_rdap;
module.exports._rdapBaseFor = rdapBaseFor;
module.exports._prefixMatch = prefixMatch;
module.exports._regCache = REG_CACHE;
module.exports._boot = BOOT;
module.exports.cacheGet = cacheGet;
module.exports.cacheSet = cacheSet;
module.exports.API_VERSION = V;
