// node factory/daemon/tests/operations_expiry.cjs — 用可控时钟覆盖页面后台冻结和迟到响应。
const assert = require('node:assert/strict');
const vm = require('node:vm');
const html = require('node:fs').readFileSync(`${__dirname}/../../web/index.html`, 'utf8');
const events = {}, requests = [], elements = new Map();
let now = 50000, timer;
class Element {
  value = '';
  children = [];
  get textContent() { return this.children.map(c => c.textContent ?? c).join(' '); }
  set textContent(value) { this.children = [String(value)]; }
  replaceChildren(...children) { this.children = children; }
  append(...children) { this.children.push(...children); }
  addEventListener(event, handler) { this[event] = handler; }
  focus() {}
  reset() {}
  setAttribute() {}
}
function get(id) {
  if (!elements.has(id)) elements.set(id, new Element());
  return elements.get(id);
}
const listen = (event, fn) => events[event] = fn;
const ctx = vm.createContext({
  document: { getElementById: get, addEventListener: listen, querySelectorAll: () => [],
    createElement: () => new Element(), createDocumentFragment: () => new Element() },
  window: { addEventListener: listen }, AbortSignal,
  Date: class extends Date { static now() { return now; } }, performance: { now: () => now },
  fetch: (url, options) => new Promise(resolve => {
    resolve.params = JSON.parse(options.body || '{}'); requests.push(resolve);
  }),
  setTimeout(fn, ms) { timer = { fn, at: now + ms }; return timer; },
  clearTimeout(id) { if (timer === id) timer = null; }
});
vm.runInContext(html.split('<script>')[1].split('</script>')[0].replace(/\nrefreshAll\(\);/, ''), ctx);
const metric = {value: 1, denominator: 1, included: [], excluded: {}};
const formula = Object.fromEntries(['first_pass','defect_escape','rework_hours','stable_release','reuse_net'].map(k => [k,metric]));
const valid = {ok:true, json:async () => ({Operations:{expires_at_ms:3000, events:[], history:[], live:{missing_events:[]},
  report:{samples:1, window:{now_ms:1000,ttl_ms:86400000}, v1:formula, v2:formula, backtests:[]}}})};
async function refresh(response, latency = 0) {
  const done = ctx.refreshOperations(); now += latency; requests.shift()(response); await done;
}
(async () => {
  const data = get('ops-data'), token = get('token'); token.value = 'valid';
  await refresh(valid, 500);
  assert.match(data.textContent, /100%/);
  assert.equal(timer?.at, 52000);
  now = timer.at; timer.fn();
  assert.equal(data.textContent, '');
  await refresh(valid); now += 2001; events.visibilitychange();
  assert.equal(data.textContent, '');
  await refresh(valid, 2500); assert.equal(data.textContent, '');
  await refresh(valid); const stale = timer.fn; token.value = 'updated'; token.input();
  await refresh(valid); stale(); assert.match(data.textContent, /100%/);
  await refresh({ok:false,status:503}); assert.equal(data.textContent, '');
  const old = ctx.refreshOperations(); token.value = 'other'; token.input();
  requests.shift()(valid); await old; assert.equal(data.textContent, '');
  console.log('PASS TTL, foreground, response latency, superseded timer, failed refresh, token race');
  await pagination().catch(error => { console.error(error); process.exitCode = 1; });
  await backtests();
})().catch(error => { console.error(error); process.exitCode = 1; });


async function pagination() {
  const data = get('ops-data');
  const click = label => data.children[0].children.find(n => n.textContent === label).onclick();
  const item = project => ({reading:{project}, source:{event:{workflow_id:'work-'+project}}});
  async function answer(done, expected) {
    const request = requests.shift();
    assert.deepEqual(request.params,expected);
    const d=(await valid.json()).Operations;
    const b=expected.project==='B';
    d.events=[item(b?'b':'a')]; d.history=[{}];
    d.next_offset=64; d.next_history_offset=64; d.live.next_missing_offset=64;
    d.report.samples=b?1:expected.project?68:69;
    d.report.v1={...formula,first_pass:{...metric,numerator_decimal:String(d.report.samples),denominator:d.report.samples}};
    d.report.next_strata_offset=64;
    d.report.backtests=expected.strata_offset?[{...layer(3),line:'L65'}]:[layer(0),layer(2)];
    request({ok:true,json:async()=>({Operations:d})}); await done;
  }
  const project=get('ops-project'); project.value='A';
  await answer(ctx.refreshOperations(),{project:'A'});
  await answer(click('下一页回测'),{project:'A',strata_offset:64});
  await answer(click('下一页未填报'),{project:'A',strata_offset:64,missing_offset:64});
  project.value='B';
  await answer(click('下一页事件'),{project:'B'});
  assert.match(data.textContent,/生效范围.*项目 B/);
  assert.match(data.textContent,/样本 1 次/); assert.match(data.textContent,/1 \/ 1/);
  assert.match(data.textContent,/work-b/);
  project.value='A'; await answer(ctx.refreshOperations(),{project:'A'});
  project.value=''; await answer(click('下一页未填报'),{});
  assert.match(data.textContent,/生效范围.*全部可见项目/); assert.match(data.textContent,/69 \/ 69/);
  get('ops-event_id').value='one'; await answer(ctx.refreshOperations(),{event_id:'one'});
  get('ops-event_id').value=''; await answer(click('下一页修订'),{});
  assert.match(data.textContent,/生效范围.*全部事件/);
  console.log('PASS submitted scope and independent paging, A to B, clear project and event');
}
function layer(pairs) {
  return {line:'L'+pairs, pairs, samples:5, calibrated:pairs>=3,
    estimated_range:pairs?[2,'18446744073709551615']:null, observed_ms:pairs?[1000,3000]:null};
}
async function backtests() {
  const d=(await valid.json()).Operations;
  d.report.backtests=[layer(0),layer(2)];d.report.next_strata_offset=64;
  ctx.renderOperations(d,{});
  const rows=()=>get('ops-data').children[0].children.map(n=>n.textContent);
  assert.match(rows().find(t=>t.includes('L0')),/历史窗口 不可用.*估算区间 不可用.*未校准/);
  assert.match(rows().find(t=>t.includes('L2')),/00:00:01\.000Z.*00:00:03\.000Z.*2.*18446744073709551615 token.*未校准/);
  d.report.backtests=[{...layer(3),line:'L65'}];
  ctx.renderOperations(d,{strata_offset:64});
  assert.match(rows().find(t=>t.includes('L65')),/00:00:01\.000Z.*00:00:03\.000Z.*2.*18446744073709551615 token.*可校准/);
  console.log('PASS paired windows, exact token ranges, 0/2/3 pairs and stratum 65');
}
