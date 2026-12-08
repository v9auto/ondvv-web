/* 本地测试 /api/ip 的 5 分钟同 IP 缓存（不依赖 Vercel）：
   node test-api-cache.js
   1) 显式 ?ip= 第一次：x-ondvv-cache=MISS，cache-control 带 s-maxage=300
   2) 同一 IP 第二次：x-ondvv-cache=HIT，body 与第一次逐字相同，耗时近 0
   3) 不带 ?ip=（自检）：cache-control=no-store，且不会命中上面那条缓存
*/
const fn = require('./api/ip.js');

function call(query) {
  return new Promise((resolve) => {
    const headers = {};
    const res = {
      statusCode: 0,
      setHeader: (k, v) => { headers[k.toLowerCase()] = v; },
      end: (body) => resolve({ headers, statusCode: res.statusCode, body })
    };
    const req = { query, headers: { 'x-forwarded-for': '203.0.113.9' } };
    fn(req, res).catch(e => resolve({ headers, statusCode: 500, body: JSON.stringify({ err: e.message }) }));
  });
}

(async () => {
  const ip = process.argv[2] || '45.30.66.96';
  const t0 = Date.now();
  const a = await call({ ip });
  const t1 = Date.now();
  const b = await call({ ip });
  const t2 = Date.now();
  const c = await call({});
  console.log('1st explicit :', a.headers['x-ondvv-cache'], a.headers['cache-control'], (t1 - t0) + 'ms');
  console.log('2nd explicit :', b.headers['x-ondvv-cache'], b.headers['cache-control'], (t2 - t1) + 'ms');
  console.log('identical    :', a.body === b.body);
  console.log('self-check   :', c.headers['x-ondvv-cache'] || '(none)', c.headers['cache-control'], 'sameAsExplicit=' + (c.body === a.body));
  const first = JSON.parse(a.body), second = JSON.parse(b.body);
  console.log('coverage     :', JSON.stringify(first.coverage), 'degraded=' + first.degraded);
  console.log('elapsedMs    :', first.elapsedMs, '->', second.elapsedMs, '(cached body keeps the measured elapsedMs)');
  console.log('evidence     :', (first.evidence || []).map(e => e.k + ':' + e.src).join(' | '));
})();
