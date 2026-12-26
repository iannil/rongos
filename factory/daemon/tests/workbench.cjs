// node factory/daemon/tests/workbench.cjs
const assert = require('node:assert/strict');
const vm = require('node:vm');
const html = require('node:fs').readFileSync(`${__dirname}/../../web/index.html`, 'utf8');
const calls = [], fields = new Map();
class Element {
  value = ''; children = []; style = {};
  set innerHTML(_) { assert.fail('unsafe customer DOM'); }
  get textContent() { return this.children.map(c => c.textContent ?? c).join(' '); }
  set textContent(v) { this.children = [String(v)]; }
  replaceChildren(...items) { this.children = items; }
  append(...items) { this.children.push(...items); }
  addEventListener(name, handler) { this[name] = handler; }
  reset() {} focus() {} setAttribute() {} querySelectorAll() { return []; }
}
function get(id) {
  if (!fields.has(id)) fields.set(id, new Element());
  return fields.get(id);
}
const ctx = vm.createContext({document:{getElementById:get, querySelectorAll:()=>[], addEventListener(){},
  createElement:()=>new Element(), createElementNS:()=>new Element(), createDocumentFragment:()=>new Element()},
  window:{addEventListener(){}}, AbortSignal, performance, clearTimeout, setTimeout,
  fetch:(url, options)=>new Promise(resolve=>calls.push({url,options,resolve}))});
vm.runInContext(html.split('<script>')[1].split('</script>')[0].replace(/\nrefreshAll\(\);/, ''),ctx);
const payload = '<svg onload=alert(1)>';
const plan = {plan_id:'test',organization:'alpha',space_id:'p',change_diff:payload,device_group:'east',
  state:'draft',targets:['a','b'],target_state:{},approval_valid_until_ms:0};
const answer = async (promise, request, data, status=200) => {
  const call = calls.shift();
  assert.equal(call.url,'/api/v1/workbench');
  assert.equal(call.options.headers.Authorization,'Bearer dev');
  assert.deepEqual(JSON.parse(call.options.body), request);
  call.resolve({status,ok:status===200,json:async()=>data}); await promise;
};
(async()=>{
  assert.equal(typeof get('wb-plans').onclick,'function','missing workbench');
  const token=get('token'), scope={organization:'alpha',space_id:'p'};
  const init=()=>{token.value='dev';get('wb-org').value='alpha';get('wb-space').value='p';};
  for (const expired of [false,true]) {
    init(); get('cp-text').value='draft-A';
    if (expired) {
      const check=ctx.runDesensitize();
      calls.shift().resolve({status:401}); await check;
    } else {
      token.value='other'; token.input();
    }
    assert.equal(get('cp-text').value,'','never retain private input after an identity change');
  }
  const alerts=[];
  ctx.alert=msg=>alerts.push(msg);
  for (const issue of [ctx.setModelRoute,ctx.useModelTier,ctx.setModelUpstream]) {
    init(); const request=issue(); const old=calls.shift();
    token.value='other';token.input();init();token.input();
    old.resolve({status:200,json:async()=>({exit_code:0})});await new Promise(setImmediate);
    assert.deepEqual(alerts,[]);assert.equal(calls.length,0);await request;
  }
  init();
  const loading=get('wb-scope').onsubmit({preventDefault(){}});
  await answer(Promise.resolve(),{BlueprintList:scope},{Blueprints:[]});
  await new Promise(setImmediate);
  const item={origin:'market',category:'business',status:'controlled',version:'1'};
  await answer(loading,'MarketListing',{MarketListing:[
    {...item,organization:'alpha',component_id:'own'},
    {...item,organization:'beta',component_id:'foreign'}
  ]});
  assert.deepEqual(get('wb-part').children.map(x=>x.value),['own']);
  for (const back of [false,true]) {
    init();
    let finish;
    const old=ctx.loadSbom();
    calls.shift().resolve({status:200,json:()=>new Promise(resolve=>{finish=resolve;})});
    await new Promise(setImmediate);
    assert.equal(typeof finish,'function');
    token.value='other'; token.input();
    if(back) { token.value='dev'; token.input(); }
    const fresh=ctx.loadSbom();
    calls.shift().resolve({status:200,json:async()=>({id:'NEW_ONLY'})});await fresh;
    finish({id:'A_ONLY'});await old;
    assert.match(get('cp-out').textContent,/NEW_ONLY/);
    assert.doesNotMatch(get('cp-out').textContent,/A_ONLY/);
  }
  init();
  const list=()=>answer(get('wb-plans').onclick(),{RolloutPlans:scope},{RolloutPlans:[plan]});
  const preview=()=>{get('wb-plan').value='test';return get('wb-view').onclick();};
  const request={RolloutPlanView:{plan_id:'test'}}, data={RolloutPlanView:{plan,environment:null,rollback_point:null}};
  const result=get('wb-impact');
  await list(); await answer(preview(),request,data);
  assert.ok(result.textContent.includes(payload)); assert.match(result.textContent,/未验证|不可见|不可用/);
  await answer(preview(),request,{},403);assert.equal(result.textContent,'');assert.equal(get('wb-plan').textContent,'');
  await list(); const late=preview(); token.value='other';token.input();init();token.input();
  await answer(late,request,data);assert.equal(result.textContent,'');
  init(); await list(); const old=preview();get('wb-space').value='q';get('wb-scope').input();
  await answer(old,request,data);assert.equal(result.textContent,'');
  init();await list();await answer(preview(),request,data);ctx.expireIdentity(vm.runInContext('identityGeneration',ctx),'dev');
  assert.equal(result.textContent,'');assert.equal(calls.length,0);
  init(); await list(); await answer(preview(),request,data);
  const failed=preview(); calls.shift().resolve({status:503,json:async()=>{throw Error('not JSON');}}); await failed;
  assert.equal(result.textContent,''); assert.equal(get('wb-panel').hidden,true);
  // A validation refusal is a successful response with structured diagnostics.
  // A transport error instead clears all customer state, including the draft.
  const id={blueprint_id:'a'}, bp={...scope,...id,history:[{},{}],revisions:[],undo_stack:[],
    draft:{app_id:payload,nodes:[{node_id:'a',component_id:payload,version:'1',layout:'0;display:none'}],edges:[]}};
  get('wb-list').value='a'; get('wb-from').value='a';
  await answer(get('wb-open').onclick(),{BlueprintGet:id},{Blueprint:bp});
  assert.ok(get('wb-board').textContent.includes(payload));
  assert.equal(get('wb-board').children[1].style.left,'24px');
  const guarded=(edit,expected_seq=2)=>({BlueprintEdit:{expected_seq,edit}});
  const refusal={ok:false,cycle:true,unlocked:[],conflicts:[payload],missing:[],ambiguous:[]};
  await answer(get('wb-check').onclick(),guarded({BlueprintValidate:id}),{BlueprintValidation:refusal});
  assert.match(get('wb-report').textContent,/依赖成环/); assert.ok(get('wb-report').textContent.includes(payload));
  assert.ok(get('wb-board').textContent.includes(payload));
  await answer(get('wb-check').onclick(),guarded({BlueprintValidate:id}),{BlueprintValidation:{...refusal,ok:true,cycle:false,order:['a'],resolutions:[]}});
  await answer(get('wb-undo').onclick(),guarded({BlueprintUndo:id},3),{},409);
  assert.match(get('wb-status').textContent,/已变更/);
  assert.equal(get('wb-report').textContent,''); assert.equal(get('wb-board').textContent,'');
  get('wb-list').value='a'; await answer(get('wb-open').onclick(),{BlueprintGet:id},{Blueprint:bp});
  await answer(get('wb-undo').onclick(),guarded({BlueprintUndo:id}),{},401);
  for (const key of ['board','name','report','details','rev','edges','part','version','impact']) assert.equal(get('wb-'+key).textContent,'');
  assert.equal(calls.length,0);
  console.log('工作台通过只读、文本渲染、循环拒绝、失败清屏、身份与空间切换、迟到响应检查');
})().catch(e=>{console.error(e);process.exitCode=1;});
