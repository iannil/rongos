// node factory/daemon/tests/knowledge_portal.cjs
const assert = require('node:assert/strict');
const vm = require('node:vm');
const html = require('node:fs').readFileSync(`${__dirname}/../../web/index.html`, 'utf8');
const fields = new Map(), calls = [];
class Element {
  value = ''; children = [];
  get textContent() { return this.children.map(c => c.textContent ?? c).join(' '); }
  set textContent(value) { this.children = [String(value)]; }
  set innerHTML(_) { assert.fail('unsafe DOM'); }
  replaceChildren(...items) { this.children = items; }
  append(...items) { this.children.push(...items); }
  addEventListener(event, handler) { this[event] = handler; }
  focus() {} reset() {} setAttribute() {}
}
function get(id) {
  if (!fields.has(id)) fields.set(id, new Element());
  return fields.get(id);
}
const ctx = vm.createContext({document: {getElementById:get, querySelectorAll:()=>[], addEventListener(){},
  createElement:()=>new Element(), createDocumentFragment:()=>new Element()}, window:{addEventListener(){}},
  fetch:(url, options)=>new Promise(resolve=>calls.push({url,options,resolve})), AbortSignal,performance,clearTimeout, setTimeout});
vm.runInContext(html.split('<script>')[1].split('</script>')[0].replace(/\nrefreshAll\(\);/, ''),ctx);
(async()=>{
  const token=get('token'), data=get('kb-data'); token.value='dev';get('kb-org').value='alpha';get('kb-space').value='p';
  const ticketId = '<img onerror=1>';
  get('ticket-id').value=ticketId;
  let lookup=ctx.ticketAction('history');let call=calls.shift();
  assert.equal(call.url,'/api/v1/tickets/history');
  assert.deepEqual(JSON.parse(call.options.body), {id:ticketId});
  const details={status:200,json:async()=>({TicketHistory:{ticket:{id:ticketId},events:[],sla:{target_ms:null}}})};
  call.resolve(details);await lookup;assert.match(get('ticket-output').textContent, /<img onerror=1>/);
  lookup=ctx.ticketAction('history');call=calls.shift();token.input();call.resolve(details);await lookup;
  assert.equal(get('ticket-output').textContent,'');
  get('ticket-id').value='test';get('ticket-note').value='not done';
  ctx.window.confirm=()=>true;lookup=ctx.ticketAction('reject');call=calls.shift();
  assert.equal(call.url,'/api/v1/tickets/reject');
  assert.deepEqual(JSON.parse(call.options.body),{id:'test',reason:'not done'});
  call.resolve({status:403,json:async()=>({Err:{message:'拒绝'}})});await lookup;
  assert.match(get('ticket-output').textContent,/拒绝/);
  const list=()=>ctx.queryKnowledge('list');
  const ok={ok:true,json:async()=>({KnowledgeVersions:[{id:'<img onerror=1>',kind:'skill',version:1,active:true,approved_by:'peer',binding:{}}]})};
  let pending=list();let req=calls.shift();assert.equal(req.url,'/api/v1/knowledge/list');assert.equal(req.options.headers.Authorization,'Bearer dev');
  req.resolve(ok);await pending;assert.match(data.textContent,/<img onerror=1>/);assert.match(data.textContent,/peer/);
  pending=list();assert.equal(data.textContent,'');token.value='ops';token.input();calls.shift().resolve(ok);await pending;assert.equal(data.textContent,'');
  get('kb-org').value='alpha';get('kb-space').value='p';pending=list();const newer=list();calls.pop().resolve({ok:false,status:403});await newer;
  calls.shift().resolve(ok);await pending;assert.equal(data.textContent,'');assert.match(get('kb-status').textContent,/权限/);
  pending=list();get('kb-space').value='q';calls.shift().resolve(ok);await pending;assert.equal(data.textContent,'');
  assert.equal(calls.length,0);
  const skill = {kind:'skill',id:'guide',version:2};
  ctx.window.confirm=()=>false;
  ctx.changeKnowledge(skill,'approve','批准');assert.equal(calls.length,0);
  ctx.window.confirm=message=>message.includes('批准') && message.includes('guide@2');
  pending=ctx.changeKnowledge(skill,'approve','批准');req=calls.shift();
  assert.equal(req.url,'/api/v1/knowledge/change');
  assert.deepEqual(JSON.parse(req.options.body),{organization:'alpha',space_id:'q',...skill,op:'approve'});
  req.resolve({ok:true,json:async()=>'Ok'});await pending;assert.equal(calls.length,0);
  get('kb-work').value='wf';pending=ctx.queryKnowledge('history');req=calls.shift();
  assert.equal(JSON.parse(req.options.body).workflow_id,'wf');
  const record={hits:[{id:'guide',version:2,fragment_id:'guide:2:1',location:{page:2,paragraph:3}}],retrieval:{mode:'bm25',usage:{status:'not_requested'}}};
  req.resolve({ok:true,json:async()=>({KnowledgeContexts:[{workflow_id:'wf',skills:[],rules:[],tools:{},searches:[record],discarded:[{receipt:'receipt-17',usage:{status:'settled',input_tokens:13}}]}]})});
  await pending;assert.match(data.textContent,/guide:2:1/);assert.match(data.textContent,/第 2 页/);assert.match(data.textContent,/已丢弃.*13.*receipt-17/);
  const render=(reason,usage={status:'not_requested'})=>ctx.kbContext({skills:[],rules:[],tools:{},searches:[{...record,retrieval:{...record.retrieval,reason,candidates:7,usage}}]}).textContent;
  assert.match(render(null),/文本检索 · 7 个候选/);
  assert.match(render('missing_aid'),/缺少 AID/);
  assert.match(render('timeout',{status:'unknown',reconciliation_id:42}),/向量请求超时.*用量未知.*42/);
  assert.match(render('HIDDEN'),/原因未知/);assert.doesNotMatch(render('HIDDEN'),/HIDDEN/);
  pending=list();calls.shift().resolve({ok:false,status:503});await pending;assert.equal(data.textContent,'');
  const projected=(edit,actions)=>({...ok,json:async()=>({...await ok.json(),KnowledgeActions:{edit,versions:[actions]}})});
  const auth=get('auth-msg');token.value='';token.input();
  const anonymous=ctx.api('/api/v1/spaces');calls.shift().resolve({status:401});await anonymous;
  assert.match(auth.textContent,/令牌/);
  token.value='dev';token.input();const switched=auth.textContent==='';
  get('kb-org').value='alpha';get('kb-space').value='p';
  auth.textContent='令牌缺失或无效';pending=list();calls.shift().resolve(projected(true,[]));await pending;
  const valid=auth.textContent==='' && !get('kb-edit').hidden && !data.textContent.includes('停用');
  const refresh=ctx.refreshAll();const [ops,overview]=calls.splice(0);
  overview.resolve({status:401});ops.resolve({ok:false,status:401});await new Promise(resolve=>setImmediate(resolve));
  const cleared=!data.textContent && get('kb-edit').hidden && auth.textContent.includes('令牌');
  assert.equal(calls.length,0,'401 must stop the current refresh');
  await refresh;
  const late=list(),old=calls.shift();const expired=ctx.api('/api/v1/spaces');calls.shift().resolve({status:401});await expired;
  old.resolve(projected(true,[]));await late;const stale=!data.textContent && auth.textContent.includes('令牌');
  const first=ctx.api('/api/v1/spaces'), firstResponse=calls.shift();
  token.value='ops';token.input();token.value='dev';token.input();get('kb-org').value='alpha';get('kb-space').value='p';
  pending=list();calls.shift().resolve(projected(false,['disable']));await pending;
  firstResponse.resolve({status:401});await first;
  const current=auth.textContent==='' && data.textContent.includes('停用') && get('kb-edit').hidden;
  assert.deepEqual({switched,valid,cleared,stale,current},{switched:true,valid:true,cleared:true,stale:true,current:true});
  const metric={value:1,denominator:1,included:[],excluded:{}};
  const formula=Object.fromEntries(['first_pass','defect_escape','rework_hours','stable_release','reuse_net'].map(k=>[k,metric]));
  const report={samples:17,window:{now_ms:1000,ttl_ms:86400000},v1:formula,v2:formula,backtests:[]};
  const opsOK={ok:true,json:async()=>({Operations:{events:[],history:[],live:{missing_events:[]},report}})};
  const draft=get('kb-id'), dashboard=get('ops-data');get('kb-draft').reset=()=>{draft.value='';};
  const race=async (start,success)=>{
    const previous=start(), rejectOld=calls.shift(), latest=start();
    calls.shift().resolve(success);await latest;
    get('kb-edit').open=true;draft.value='draft-v2';
    rejectOld.resolve({ok:false,status:401});await previous;
    return auth.textContent==='' && draft.value==='draft-v2' && !get('kb-edit').hidden && get('kb-edit').open && data.textContent.includes('peer');
  };
  const kbKept=await race(list,projected(true,[]));
  pending=list();calls.shift().resolve(projected(true,[]));await pending;
  const opsKept=await race(()=>ctx.refreshOperations(),opsOK) && dashboard.textContent.includes('样本 17 次');
  const nowInvalid=ctx.refreshOperations();calls.shift().resolve({ok:false,status:401});await nowInvalid;
  assert.equal(data.textContent+dashboard.textContent+draft.value,'');assert.match(auth.textContent,/令牌/);
  pending=list();calls.shift().resolve(projected(true,[]));await pending;draft.value='draft';
  pending=list();calls.shift().resolve({ok:false,status:401});await pending;
  assert.equal(data.textContent+draft.value,'');assert.match(auth.textContent,/令牌/);
  assert.deepEqual({kbKept,opsKept},{kbKept:true,opsKept:true});
  console.log('PASS same-token superseded 401 preserves results and draft, current 401 clears both');
  console.log('PASS current identity 401, stale success and stale 401, server actions');
  console.log('PASS knowledge scope, token, late responses, access denial, safe DOM, explicit writes, history');
})().catch(e=>{console.error(e);process.exitCode=1;});
