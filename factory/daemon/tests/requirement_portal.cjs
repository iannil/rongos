// node factory/daemon/tests/requirement_portal.cjs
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
  assert.match(html,/id="req-review"/);
  const token = get('token'), view = get('req-data'); token.value = 'gina';
  const row = {organization:'alpha',space_id:'project',set_id:'req',rev:'9007199254740993',
    source_id:'src',source_anchor:'p2#3',source_text:'1. 甲；乙',items:[
      {item_id:'req-0001',text:'甲',span:{start:3,end:6},acceptance:['<img onerror=1>']},
      {item_id:'req-0002',text:'乙',span:{start:9,end:12},acceptance:['乙验收'],confirmed:{by:'alice'}}]};
  const list = {ok:true,json:async()=>({Requirements:[row]})};
  const query = () => get('req-load').onclick();
  const first = query(), request = calls.shift();
  assert.equal(request.url,'/api/v1/requirements');
  assert.equal(request.options.headers.Authorization,'Bearer gina');
  request.resolve(list); await first;
  for (const text of ['p2#3','1. 甲；乙','req-0001','<img onerror=1>','乙验收','alice']) assert.ok(view.textContent.includes(text),text);
  function buttons(el) {return [ ...(el.onclick ? [el] : []), ...(el.children || []).flatMap(buttons) ];}
  const [confirm] = buttons(view); assert.equal(buttons(view).length,1);
  ctx.window.confirm=()=>false; await confirm.onclick(); assert.equal(calls.length,0);
  ctx.window.confirm=()=>true; const submit = confirm.onclick(), post = calls.shift();
  assert.equal(post.url,'/api/v1/requirements/confirm'); assert.equal(post.options.method,'POST');
  assert.deepEqual(JSON.parse(post.options.body),{organization:'alpha',set_id:'req',rev:row.rev,item_id:'req-0001'});
  post.resolve({ok:true,json:async()=>({Requirement:{...row,items:[{...row.items[0],confirmed:{by:'gina'}},row.items[1]]}})});
  await submit; assert.match(view.textContent,/gina/);assert.equal(buttons(view).length,0);
  const late = query(); token.value='bob'; token.input(); calls.shift().resolve(list); await late;
  assert.equal(view.textContent,'');await confirm.onclick();assert.equal(calls.length,0);
  const denied = query();calls.shift().resolve({ok:false,status:403});await denied;
  assert.equal(view.textContent,'');assert.match(get('req-status').textContent,/权限/);
  const historical = query();
  calls.shift().resolve({ok:true,json:async()=>({Requirements:[{...row,frozen:true}]})});
  await historical;assert.equal(buttons(view).length,0);assert.match(view.textContent,/旧基线未确认/);
  const current = query();calls.shift().resolve(list);await current;
  const [next] = buttons(view); const pending = next.onclick();
  calls.shift().resolve({ok:false,status:401});await pending;
  assert.equal(view.textContent,'');assert.match(get('auth-msg').textContent,/令牌/);
  await next.onclick();assert.equal(calls.length,0);
  console.log('PASS requirement comparison, safe DOM, individual confirmation, exact revision and stale credentials');
})().catch(e=>{console.error(e.message.slice(0,250));process.exitCode=1;});
