const apiBase=document.documentElement.dataset.apiBase||'';
const cardReady=document.getElementById('cardReady');
const loadCardButton=document.getElementById('loadCardButton');
const atList=document.getElementById('atList');
const addAtButton=document.getElementById('addAtButton');
const importAtButton=document.getElementById('importAtButton');
const atFileInput=document.getElementById('atFileInput');
const atCount=document.getElementById('atCount');
const startButton=document.getElementById('startButton');
const linkOnlyButton=document.getElementById('linkOnlyButton');
const extractOnlyButton=document.getElementById('extractOnlyButton');
const stopButton=document.getElementById('stopButton');
const copyButton=document.getElementById('copyButton');
const clearButton=document.getElementById('clearButton');
const taskRows=document.getElementById('taskRows');
const statusBox=document.getElementById('status');
const progressText=document.getElementById('progressText');
const progressPercent=document.getElementById('progressPercent');
const progressBar=document.getElementById('progressBar');
const bindProxyPoolInput=document.getElementById('bindProxyPool');
const promoProxyPoolInput=document.getElementById('promoProxyPool');
const bindProxyCount=document.getElementById('bindProxyCount');
const promoProxyCount=document.getElementById('promoProxyCount');
const checkoutCountrySelect=document.getElementById('checkoutCountry');
const checkoutCountryTag=document.getElementById('checkoutCountryTag');
const checkoutCountryHint=document.getElementById('checkoutCountryHint');
const batchConcurrencyInput=document.getElementById('batchConcurrency');
const CHECKOUT_CURRENCY_MAP={
  PH:'PHP',US:'USD',TR:'TRY',GB:'GBP',SG:'SGD',JP:'JPY',
  CA:'CAD',AU:'AUD',DE:'EUR',FR:'EUR',IE:'EUR',IN:'INR',
};
function selectedCheckoutCountry(){
  const value=String(checkoutCountrySelect?.value||'AUTO').trim().toUpperCase();
  if(!value||value==='AUTO')return 'AUTO';
  return /^[A-Z]{2}$/.test(value)?value:'AUTO';
}
function currencyForCheckoutCountry(country){
  const code=String(country||'AUTO').toUpperCase();
  if(code==='AUTO')return 'AUTO';
  return CHECKOUT_CURRENCY_MAP[code]||'USD';
}
function refreshCheckoutCountryUi(){
  const country=selectedCheckoutCountry();
  const currency=currencyForCheckoutCountry(country);
  if(checkoutCountryTag){
    checkoutCountryTag.textContent=country==='AUTO'?'CHECKOUT AUTO':('CHECKOUT '+country+'/'+currency);
  }
  if(checkoutCountryHint){
    if(country==='PH'){
      checkoutCountryHint.innerHTML='已选 <b>PH / PHP</b>：生成菲律宾短链风格 Checkout。代理池 1/2 可随意填；为降低 400，建议至少有一侧接近 PH 出口。';
    }else if(country==='AUTO'){
      checkoutCountryHint.innerHTML='<b>AUTO</b>：账单国家/货币跟随代理池 1 实际出口（旧行为）。代理池 2 在 AUTO 下仍优先 TR 优惠线路。';
    }else{
      checkoutCountryHint.innerHTML='已固定 Checkout 国家 <b>'+country+' / '+currency+'</b>。代理池可随意填写，但出口尽量与 '+country+' 一致，否则可能触发 country-match 400。';
    }
  }
}
function checkoutCountryPayload(){
  const checkout_country=selectedCheckoutCountry();
  return{
    checkout_country,
    billing_country:checkout_country,
    currency:currencyForCheckoutCountry(checkout_country),
  };
}
const steps=[document.getElementById('stepCard'),document.getElementById('stepAt'),document.getElementById('stepBind'),document.getElementById('stepLink'),document.getElementById('stepPay')].filter(Boolean);

let stripe=null;
let stripeKey='';
let cardFieldsMounted=false;
const prefetchedSessions=new Map();
let cardNumberElement=null,cardExpiryElement=null,cardCvcElement=null;
const cardComplete={number:false,expiry:false,cvc:false};
let cardIsReady=false;
let stopped=false;
let running=false;
let proxyCursor=0;
// 共用 Elements 只能串行 createPaymentMethod；confirm 用独立 Stripe 实例可并行。
let paymentMethodCreateMutex=Promise.resolve();
let cardSetupPending=0;
const results=[];
const AT_IMPORT_LIMIT=500;
const MAX_BATCH_CONCURRENCY=200;
const CONCURRENCY_STORAGE_VERSION='200-v1';
const flowLogic=window.CardFlowLogic;
if(!flowLogic)throw new Error('Card flow logic failed to load');
const plusVerification=flowLogic.classifyPlus;
const chunkPaymentWaves=flowLogic.chunkPaymentWaves;
document.documentElement.dataset.cardFlowLogic='ready';
let paymentWaveLimit=MAX_BATCH_CONCURRENCY;
let runtimeConfigPromise=null;
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));

function status(text,kind=''){statusBox.textContent=text;statusBox.className=('status '+kind).trim()}
function stripeSetupFailure(value){
  const stripeError=value||{};
  const details=[];
  if(stripeError.code)details.push('code='+String(stripeError.code));
  if(stripeError.decline_code)details.push('decline_code='+String(stripeError.decline_code));
  const error=new Error((stripeError.message||'Card binding failed')+(details.length?' ('+details.join(', ')+')':''));
  error.stage='card_bind';
  error.stripeCode=String(stripeError.code||'');
  error.declineCode=String(stripeError.decline_code||'');
  return error;
}
function setStep(index){steps.forEach((el,i)=>{el.classList.toggle('active',i===index);el.classList.toggle('done',i<index)})}
function setProgress(done,total,text){const percent=total?Math.round(done*100/total):0;progressText.textContent=text||'';progressPercent.textContent=percent+'%';progressBar.style.width=percent+'%'}
function tokenLabel(token,index){return 'AT '+(index+1)+' - '+token.slice(0,12)+'...'+token.slice(-8)}
function collectJsonAccessTokens(value,found=[]){
  if(!value||typeof value!=='object')return found;
  if(Array.isArray(value)){
    for(const item of value)collectJsonAccessTokens(item,found);
    return found;
  }
  const preferred=['accessToken','access_token','access-token','at'];
  for(const key of preferred){
    const token=value[key];
    if(typeof token==='string'&&token.split('.').length===3&&token.length>300)found.push(token.trim());
  }
  for(const [key,item] of Object.entries(value)){
    if(String(key).toLowerCase().includes('sessiontoken'))continue;
    collectJsonAccessTokens(item,found);
  }
  return found;
}
function accessTokenRank(token){
  try{
    const segment=token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/');
    const claims=JSON.parse(atob(segment+'='.repeat((4-segment.length%4)%4)));
    const exp=Number(claims.exp||0),iat=Number(claims.iat||0),now=Math.floor(Date.now()/1000);
    return[(exp===0||exp>now)?1:0,iat,exp];
  }catch{return[0,0,0]}
}
function chooseLatestAccessToken(values){
  const unique=[...new Set(values.map(value=>String(value||'').trim()).filter(Boolean))];
  unique.sort((left,right)=>{
    const a=accessTokenRank(left),b=accessTokenRank(right);
    return b[0]-a[0]||b[1]-a[1]||b[2]-a[2]||right.length-left.length;
  });
  return unique[0]||'';
}
function extractToken(raw){
  const text=String(raw||'').trim();
  if(!text)return'';
  const candidates=[];
  if(text.startsWith('{')||text.startsWith('[')){
    try{
      candidates.push(...collectJsonAccessTokens(JSON.parse(text)));
    }catch{}
  }
  for(const match of text.matchAll(/["']access_?token["']\s*:\s*["']([^"']+)["']/ig))candidates.push(match[1]);
  const jwtMatches=text.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g)||[];
  candidates.push(...jwtMatches);
  candidates.push(...text.split(/[\s|,;]+/).filter(value=>value.length>300&&value.split('.').length===3));
  return chooseLatestAccessToken(candidates)||text;
}
function extractAllAccessTokens(raw){
  const text=String(raw||'').trim();
  if(!text)return[];
  const candidates=[];
  if(text.startsWith('{')||text.startsWith('[')){
    try{candidates.push(...collectJsonAccessTokens(JSON.parse(text)))}catch{}
  }
  for(const match of text.matchAll(/["'](?:access_?token|access-token|at)["']\s*:\s*["']([^"']+)["']/ig))candidates.push(match[1]);
  candidates.push(...(text.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g)||[]));
  const seen=new Set(),tokens=[];
  for(const candidate of candidates){
    const token=String(candidate||'').trim();
    if(token.length<300||token.split('.').length!==3||seen.has(token))continue;
    seen.add(token);tokens.push(token);
    if(tokens.length>=AT_IMPORT_LIMIT)break;
  }
  return tokens;
}
function renumberAtCards(){
  const cards=[...atList.querySelectorAll('.at-entry')];
  cards.forEach((card,index)=>{
    card.querySelector('.at-entry-index').textContent='AT '+String(index+1).padStart(2,'0');
    card.querySelector('.remove-at-button').disabled=cards.length===1||running;
  });
  atCount.textContent=cards.length+' AT';
}
function addAtField(value='',options={}){
  const focus=options.focus!==false;
  const refresh=options.refresh!==false;
  const card=document.createElement('article');
  card.className='at-entry';
  card.innerHTML='<div class="at-entry-head"><span class="at-entry-index"></span><span class="at-entry-state">&#21333;&#29420;&#36755;&#20837;</span><button class="remove-at-button" type="button">&#21024;&#38500;</button></div><textarea class="at-item-input" spellcheck="false" autocomplete="off" placeholder="Paste a raw AT or JSON containing accessToken"></textarea>';
  const input=card.querySelector('.at-item-input');
  input.value=value;
  input.addEventListener('input',updateCount);
  card.querySelector('.remove-at-button').addEventListener('click',()=>{if(running)return;card.remove();if(!atList.children.length)addAtField();renumberAtCards();updateCount()});
  atList.appendChild(card);
  if(refresh){renumberAtCards();updateCount()}
  if(focus)input.focus();
  return input;
}
function parseTokens(){
  const seen=new Set(),items=[];
  for(const input of atList.querySelectorAll('.at-item-input')){
    const token=extractToken(input.value);
    if(token.length<300||!token.includes('.')||seen.has(token))continue;
    seen.add(token);items.push(token);
  }
  return items;
}
function importAccessTokens(tokens,fileName=''){
  const existing=new Set(parseTokens());
  const blanks=[...atList.querySelectorAll('.at-item-input')].filter(input=>!String(input.value||'').trim());
  let added=0,duplicates=0;
  for(const token of tokens){
    if(existing.has(token)){duplicates++;continue}
    if(existing.size>=AT_IMPORT_LIMIT)break;
    const input=blanks.shift()||addAtField('',{focus:false,refresh:false});
    input.value=token;existing.add(token);added++;
  }
  renumberAtCards();updateCount();
  const source=fileName||'AT \u6587\u4ef6';
  if(added)status('\u5df2\u4ece '+source+' \u5bfc\u5165 '+added+' \u4e2a AT'+(duplicates?'\uff0c\u8df3\u8fc7 '+duplicates+' \u4e2a\u91cd\u590d\u9879':'')+'\u3002','ok');
  else if(duplicates)status('\u6587\u4ef6\u4e2d\u7684 AT \u5df2\u5168\u90e8\u5b58\u5728\u4e8e\u5217\u8868\u4e2d\u3002','error');
  else status('\u672a\u5728\u6587\u4ef6\u4e2d\u627e\u5230\u6709\u6548 AT\u3002','error');
  return added;
}
function parseProxyInput(input){
  const seen=new Set(),items=[];
  for(const line of String(input?.value||'').replace(/\r/g,'').split('\n')){
    const value=line.trim();if(!value||seen.has(value))continue;
    seen.add(value);items.push(value);
    if(items.length>=500)break;
  }
  return items;
}
function parseBindProxyPool(){return parseProxyInput(bindProxyPoolInput)}
function parsePromoProxyPool(){return parseProxyInput(promoProxyPoolInput)}
function nextProxy(){
  const pool=parseBindProxyPool();
  if(!pool.length)throw new Error('Please provide at least one US binding proxy');
  const value=pool[proxyCursor%pool.length];proxyCursor=(proxyCursor+1)%Math.max(1,pool.length);return value;
}
function updateCount(){
  const valid=parseTokens().length;
  const total=atList.querySelectorAll('.at-entry').length;
  const bindProxies=parseBindProxyPool().length;
  const promoProxies=parsePromoProxyPool().length;
  atCount.textContent=valid+' / '+total+' AT';
  bindProxyCount.textContent=bindProxies+' PROXY';
  promoProxyCount.textContent=promoProxies+' PROXY';
  if(!running){
    loadCardButton.disabled=cardFieldsMounted||!(valid&&bindProxies);
    loadCardButton.textContent=cardFieldsMounted?'\u5361\u7247\u8f93\u5165\u6846\u5df2\u52a0\u8f7d':'\u52a0\u8f7d\u5b89\u5168\u5361\u7247\u8f93\u5165\u6846';
    const proxiesReady=valid&&bindProxies&&promoProxies;
    const cardReadyForBind=cardFieldsMounted&&cardIsReady&&proxiesReady;
    startButton.disabled=!cardReadyForBind;
    startButton.textContent='\u7ed1\u5361\u3001\u63d0\u94fe\u5e76\u534f\u8bae\u652f\u4ed8';
    if(linkOnlyButton){
      linkOnlyButton.disabled=!cardReadyForBind;
      linkOnlyButton.textContent='\u4ec5\u7ed1\u5361\u5e76\u63d0\u94fe';
    }
    if(extractOnlyButton){
      // 只提链：不需要加载 Stripe 卡框
      extractOnlyButton.disabled=!proxiesReady;
      extractOnlyButton.textContent='\u53ea\u63d0\u94fe';
    }
  }
}

async function api(url,options={}){
  let response;
  try{
    response=await fetch(url,{credentials:'include',...options});
  }catch(cause){
    const error=new Error(cause?.message||'Network request failed');
    error.httpStatus=0;error.networkError=true;throw error;
  }
  const data=await response.json().catch(()=>({}));
  if(!response.ok||data.error||data.ok===false){
    const code=data.error||('HTTP '+response.status);
    const detail=String(data.detail||'').replace(/:\/\/[^/@\s]+@/g,'://***@').trim().slice(0,300);
    const message=['AT_INVALID_OR_EXPIRED','AT_INVALIDATED_OR_EXPIRED'].includes(data.error)?'AT was invalidated by the server or rotated; use the latest AT and retry':(code+(detail?': '+detail:''));
    const error=new Error(message);
    error.httpStatus=response.status;
    error.upstreamStatus=Number(data.status||0);
    error.proxyPoolExhausted=Boolean(data.proxy_pool_exhausted);
    throw error;
  }
  return data;
}
function ensureRuntimeConfig(){
  if(runtimeConfigPromise)return runtimeConfigPromise;
  runtimeConfigPromise=api(apiBase+'/api/card-bind/config').then(config=>{
    const configured=Number(config.max_batch_concurrency||MAX_BATCH_CONCURRENCY)||MAX_BATCH_CONCURRENCY;
    paymentWaveLimit=Math.max(1,Math.min(MAX_BATCH_CONCURRENCY,configured));
    document.documentElement.dataset.paymentWaveLimit=String(paymentWaveLimit);
    return paymentWaveLimit;
  }).catch(()=>paymentWaveLimit);
  return runtimeConfigPromise;
}
function retryableNetworkError(error){
  if(error?.proxyPoolExhausted)return false;
  const http=Number(error?.httpStatus||0);
  const upstream=Number(error?.upstreamStatus||0);
  const message=String(error?.message||'').toLowerCase();
  if(error?.networkError)return true;
  if([502,503,504].includes(http)&&(!upstream||upstream>=500||upstream===403))return true;
  return /network|timeout|timed out|connection|transport|tls|ssl|empty reply|temporar|upstream/.test(message);
}
async function apiWithRetry(url,options={},attempts=3,onRetry=null){
  let lastError=null;
  for(let attempt=1;attempt<=attempts;attempt++){
    try{return await api(url,options)}
    catch(error){
      lastError=error;
      if(!retryableNetworkError(error)||attempt>=attempts)throw error;
      if(onRetry)onRetry(attempt,attempts,error);
      await sleep(1000*attempt);
    }
  }
  throw lastError||new Error('Network request failed');
}
async function apiWithProxyRetry(url,baseBody,attempts=3,onRetry=null){
  let lastError=null;
  for(let attempt=1;attempt<=attempts;attempt++){
    const proxy=nextProxy();
    const body={...baseBody,proxy,proxy_pool:parseBindProxyPool()};
    try{return await api(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})}
    catch(error){
      lastError=error;
      if(!retryableNetworkError(error)||attempt>=attempts)throw error;
      if(onRetry)onRetry(attempt,attempts,error);
      await sleep(1000*attempt);
    }
  }
  throw lastError||new Error('Proxy request failed');
}
function findLink(value){
  if(!value)return'';
  if(typeof value==='string'&&/^https:\/\/(?:chatgpt\.com\/checkout|pay\.openai\.com\/)/.test(value))return value;
  if(Array.isArray(value)){for(const item of value){const found=findLink(item);if(found)return found}}
  else if(typeof value==='object'){for(const item of Object.values(value)){const found=findLink(item);if(found)return found}}
  return'';
}
function updatePlusStatus(row,verification){
  const target=row?.querySelector('.row-plus');
  if(target)target.textContent=verification.label;
}
function finalTaskPresentation(verification){
  if(verification.verified)return{stage:'Completed',kind:'success'};
  if(verification.state==='verification_required')return{stage:'Payment verification required',kind:'running'};
  if(verification.state==='not_plus')return{stage:'Payment completed / Plus not received',kind:'running'};
  if(verification.state==='unknown')return{stage:'Payment completed / Plus check failed',kind:'running'};
  return{stage:'Waiting for Plus verification',kind:'running'};
}

const challengeModal=document.getElementById('challengeModal');
const challengeFrame=document.getElementById('challengeFrame');
const challengeOpenLink=document.getElementById('challengeOpenLink');
const challengeContinueButton=document.getElementById('challengeContinueButton');
const challengeCloseButton=document.getElementById('challengeCloseButton');
const challengeMeta=document.getElementById('challengeMeta');
const challengeStatus=document.getElementById('challengeStatus');
const challengeWaiters=new Map(); // jobId -> {resolve,reject}

function challengePageUrl(jobId){
  return apiBase+'/api/unified-flow/jobs/'+jobId+'/challenge';
}
function closeChallengeModal(){
  if(!challengeModal)return;
  challengeModal.hidden=true;
  if(challengeFrame)challengeFrame.removeAttribute('src');
}
function openChallengeModal(jobId,task){
  if(!challengeModal)return Promise.reject(new Error('Challenge UI missing'));
  const url=challengePageUrl(jobId);
  const email=task?.account_email||'';
  const step=(task?.challenge||task?.result?.challenge||{}).step||'set_default';
  if(challengeMeta)challengeMeta.textContent=(email?email+' · ':'')+'步骤 '+step+' · 完成验证后点继续';
  if(challengeStatus){challengeStatus.textContent='请完成验证页，然后点「验证完成，继续任务」';challengeStatus.className='inline-state'}
  if(challengeOpenLink){challengeOpenLink.href=url}
  if(challengeFrame){challengeFrame.src=url}
  challengeModal.hidden=false;
  challengeModal.dataset.jobId=jobId;
  return new Promise((resolve,reject)=>{
    // If multiple waiters for same job, keep the latest.
    const prev=challengeWaiters.get(jobId);
    if(prev)prev.reject(new Error('Challenge replaced'));
    challengeWaiters.set(jobId,{resolve,reject});
  });
}
async function submitChallengeContinue(jobId){
  if(challengeStatus){challengeStatus.textContent='正在提交并重试任务…';challengeStatus.className='inline-state'}
  if(challengeContinueButton)challengeContinueButton.disabled=true;
  try{
    const data=await api(apiBase+'/api/unified-flow/jobs/'+jobId+'/challenge/continue',{method:'POST'});
    if(challengeStatus){challengeStatus.textContent='已继续，等待任务推进';challengeStatus.className='inline-state ok'}
    closeChallengeModal();
    const waiter=challengeWaiters.get(jobId);
    if(waiter){challengeWaiters.delete(jobId);waiter.resolve(data.job||{})}
    return data.job||{};
  }catch(error){
    if(challengeStatus){challengeStatus.textContent=error.message||String(error);challengeStatus.className='inline-state error'}
    throw error;
  }finally{
    if(challengeContinueButton)challengeContinueButton.disabled=false;
  }
}
if(challengeCloseButton){
  challengeCloseButton.addEventListener('click',()=>{
    const jobId=challengeModal?.dataset?.jobId||'';
    closeChallengeModal();
    const waiter=jobId?challengeWaiters.get(jobId):null;
    if(waiter){
      challengeWaiters.delete(jobId);
      waiter.reject(new Error('已关闭人机验证窗口（任务仍暂停在服务器，可刷新后重新打开）'));
    }
  });
}
if(challengeContinueButton){
  challengeContinueButton.addEventListener('click',async()=>{
    const jobId=challengeModal?.dataset?.jobId||'';
    if(!jobId)return;
    try{await submitChallengeContinue(jobId)}catch{}
  });
}
function addRow(id,label){
  const row=document.createElement('div');row.className='task-row';row.id=id;
  if(id)row.dataset.jobId=id;
  row.innerHTML='<div class="row-account-wrap"><small>&#36134;&#21495;</small><span class="row-account"></span><small class="row-plus">Plus&#24453;&#26816;&#27979;</small></div><div class="row-stage">Waiting</div><div class="row-link-wrap"><small>&#38142;&#25509;</small><a class="row-link" target="_blank" rel="noopener"></a><span class="row-message"></span></div><div class="row-actions"><button class="copy-one-button" type="button" hidden>&#22797;&#21046;&#38142;&#25509;</button><button class="retry-one-button" type="button" hidden disabled>&#37325;&#35797;&#35813; AT</button><button class="challenge-one-button secondary small" type="button" hidden>&#35299;&#20154;&#26426;</button></div>';
  row.querySelector('.row-account').textContent=label;
  const copy=row.querySelector('.copy-one-button');
  copy.addEventListener('click',async()=>{
    const link=row.querySelector('.row-link').href;
    if(!link)return;
    await navigator.clipboard.writeText(link);
    copy.textContent='Copied';
    setTimeout(()=>copy.innerHTML='&#22797;&#21046;&#38142;&#25509;',1200);
  });
  const retry=row.querySelector('.retry-one-button');
  retry.addEventListener('click',()=>retrySingleAt(row));
  const challengeBtn=row.querySelector('.challenge-one-button');
  challengeBtn.addEventListener('click',async()=>{
    const jobId=row.dataset.jobId||row.id;
    if(!jobId)return;
    try{
      const data=await apiWithRetry(apiBase+'/api/unified-flow/jobs/'+jobId,{},2);
      await openChallengeModal(jobId,data.job||{});
    }catch(error){
      updateRow(row,'打开人机失败','failed',error.message||String(error));
    }
  });
  taskRows.appendChild(row);return row;
}
function updateRow(row,stage,kind='',result=''){
  if(!row)return;
  row.className=('task-row '+kind).trim();
  row.querySelector('.row-stage').textContent=stage;
  const link=row.querySelector('.row-link');
  const message=row.querySelector('.row-message');
  const copy=row.querySelector('.copy-one-button');
  const retry=row.querySelector('.retry-one-button');
  const challengeBtn=row.querySelector('.challenge-one-button');
  const needsChallenge=/人机|challenge/i.test(String(stage||''))||/人机|challenge/i.test(String(result||''));
  if(challengeBtn){
    challengeBtn.hidden=!needsChallenge;
  }
  if(/^https:\/\//.test(result||'')){
    link.href=result;link.textContent=result;link.hidden=false;
    message.textContent='';copy.hidden=false;retry.hidden=true;
  }else{
    link.removeAttribute('href');link.textContent='';link.hidden=true;
    message.textContent=result||'';copy.hidden=true;retry.hidden=kind!=='failed'||!row._token;retry.disabled=Boolean(row._retrying)||running||cardSetupPending>0;
  }
}
function refreshRetryButtons(){
  taskRows.querySelectorAll('.retry-one-button:not([hidden])').forEach(button=>{
    const row=button.closest('.task-row');
    button.disabled=Boolean(row?._retrying)||running||cardSetupPending>0;
  });
}
function refreshOutput(){}

async function pollCheckout(taskId,onProgress=null){
  for(let i=0;i<180;i++){
    if(stopped)throw new Error('Task stopped');
    const task=await apiWithRetry(apiBase+'/api/card-flow/task/'+taskId,{},3);
    if(onProgress)onProgress(task);
    if(task.status==='done'){
      const link=findLink(task.result||task);
      if(!link)throw new Error('Checkout task completed without a link');
      return link;
    }
    if(['error','failed','cancelled'].includes(task.status))throw new Error(task.error||task.message||'Checkout extraction failed');
    await sleep(2000);
  }
  throw new Error('Checkout extraction timed out');
}
async function cancelUnifiedTask(taskId){
  if(!taskId)return;
  try{await api(apiBase+'/api/unified-flow/jobs/'+taskId+'/cancel',{method:'POST'})}catch{}
}
async function releaseUnifiedPayments(taskIds){
  return api(apiBase+'/api/unified-flow/batch-confirm',{
    method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({job_ids:taskIds})
  });
}
async function pollUnifiedTask(taskId,onProgress=null,stopAtPrepared=false){
  for(let i=0;i<900;i++){
    if(stopped){await cancelUnifiedTask(taskId);throw new Error('Task stopped')}
    const data=await apiWithRetry(apiBase+'/api/unified-flow/jobs/'+taskId,{},3);
    const task=data.job||{};
    if(onProgress)onProgress(task);
    if(task.status==='challenge_required'){
      updateRow(
        document.getElementById(taskId)||taskRows.querySelector('[data-job-id="'+taskId+'"]'),
        '需要人机验证','running',
        task.message||'请在弹窗中完成验证'
      );
      // Pause poll until operator finishes challenge UI.
      try{
        await openChallengeModal(taskId,task);
      }catch(error){
        // User closed modal — keep waiting a bit in case they continue later from another tab.
        if(String(error.message||'').includes('关闭')){
          await sleep(3000);
          continue;
        }
        throw error;
      }
      await sleep(800);
      continue;
    }
    if(stopAtPrepared&&task.status==='prepared')return task;
    if(['ready','verification_required','pending_verification'].includes(task.status))return task;
    if(['error','failed','cancelled'].includes(task.status))throw new Error(task.error||task.message||'Unified flow failed');
    await sleep(1500);
  }
  await cancelUnifiedTask(taskId);
  throw new Error('Unified flow timed out');
}
async function mountCardFields(publishableKey){
  if(typeof window.Stripe!=='function')throw new Error('Stripe \u5b89\u5168\u7ec4\u4ef6\u52a0\u8f7d\u5931\u8d25\uff0c\u8bf7\u5237\u65b0\u9875\u9762\u540e\u91cd\u8bd5');
  // Live Stripe.js (pk_live_*) refuses to mount on plain HTTP pages.
  if(String(publishableKey||'').startsWith('pk_live_')&&location.protocol!=='https:'){
    throw new Error('Live Stripe.js \u5fc5\u987b\u4f7f\u7528 HTTPS\u3002\u8bf7\u6253\u5f00 https://'+location.hostname+':5443'+location.pathname+(location.search||''));
  }
  if(cardNumberElement){try{cardNumberElement.destroy()}catch{}}
  if(cardExpiryElement){try{cardExpiryElement.destroy()}catch{}}
  if(cardCvcElement){try{cardCvcElement.destroy()}catch{}}
  for(const key of Object.keys(cardComplete))cardComplete[key]=false;
  cardIsReady=false;updateCount();
  stripeKey=publishableKey;
  cardFieldsMounted=true;
  stripe=Stripe(publishableKey);
  const elements=stripe.elements();
  const style={
    base:{fontSize:'17px',fontFamily:'"Microsoft YaHei","PingFang SC","Segoe UI",system-ui,sans-serif',color:'#f4f8ff',iconColor:'#58d9b2','::placeholder':{color:'#6f8299'}},
    invalid:{color:'#ff7388',iconColor:'#ff7388'}
  };
  cardNumberElement=elements.create('cardNumber',{showIcon:true,style});
  cardExpiryElement=elements.create('cardExpiry',{style});
  cardCvcElement=elements.create('cardCvc',{style});
  const entries=[['number',cardNumberElement,'#cardNumberElement'],['expiry',cardExpiryElement,'#cardExpiryElement'],['cvc',cardCvcElement,'#cardCvcElement']];
  let readyCount=0;
  const refreshCardState=()=>{
    cardIsReady=cardComplete.number&&cardComplete.expiry&&cardComplete.cvc;
    cardReady.textContent=cardIsReady?'Card information is complete':'Please complete card number, expiry and CVC';
    cardReady.className='inline-state '+(cardIsReady?'ok':'');updateCount();
  };
  for(const [name,element,selector] of entries){
    document.querySelector(selector).innerHTML='';
    element.on('ready',()=>{readyCount++;if(readyCount===3){cardReady.textContent='Card fields are ready';cardReady.className='inline-state ok'}});
    element.on('change',event=>{cardComplete[name]=Boolean(event.complete);const host=document.querySelector(selector);host.classList.toggle('field-complete',Boolean(event.complete));host.classList.toggle('field-invalid',Boolean(event.error));if(event.error){cardReady.textContent=event.error.message;cardReady.className='inline-state error'}else refreshCardState()});
    element.mount(selector);
  }
}
async function init(){
  cardReady.textContent='\u53ea\u63d0\u94fe\u65e0\u9700\u52a0\u8f7d\u5361\uff1b\u7ed1\u5361/\u534f\u8bae\u652f\u4ed8\u624d\u9700\u70b9\u300c\u52a0\u8f7d\u5b89\u5168\u5361\u7247\u8f93\u5165\u6846\u300d';
  cardReady.className='inline-state';
  status('\u586b\u5199 AT \u4e0e\u53cc\u4ee3\u7406\u6c60\u540e\u53ef\u76f4\u63a5\u70b9\u300c\u53ea\u63d0\u94fe\u300d\uff1b\u9700\u7ed1\u5361\u65f6\u518d\u52a0\u8f7d\u5361\u7247\u8f93\u5165\u6846\u3002');
  updateCount();
}
async function resolvePendingKey(session){
  if(!session||!session.pending)return session;
  const probeId=String(session.key_probe_id||'');
  if(!probeId)throw new Error('Stripe key probe ID is missing');
  for(let i=0;i<360;i++){
    const data=await apiWithRetry(apiBase+'/api/card-bind/key-probe/'+probeId,{},3);
    const probe=data.probe||{};
    status('Resolving Stripe key via temporary Checkout: '+Number(probe.progress||0)+'%');
    if(probe.status==='done'){
      const refreshed=(probe.session&&typeof probe.session==='object')?probe.session:{};
      const key=String(refreshed.publishable_key||probe.publishable_key||'');
      if(!key.startsWith('pk_'))throw new Error('Checkout initialization completed without a Stripe key');
      if(!String(refreshed.client_secret||'').startsWith('seti_'))throw new Error('Checkout initialized, but the refreshed SetupIntent is missing');
      return {...session,...refreshed,pending:false,publishable_key:key,publishable_key_source:'checkout_then_refetch'};
    }
    if(probe.status==='error')throw new Error(probe.error||probe.message||'Stripe key resolution failed');
    await sleep(2000);
  }
  throw new Error('Stripe key resolution timed out');
}
async function loadCardFieldsFromAt(token){
  status('Reading AT and resolving the Stripe account...');
  let session=await apiWithProxyRetry(apiBase+'/api/card-bind/session',{access_token:token},3,(attempt,total)=>status('Resolving Stripe account, proxy retry '+attempt+' / '+total));
  session=await resolvePendingKey(session);
  const key=String(session.publishable_key||'');
  if(!key.startsWith('pk_'))throw new Error('The AT/Checkout response did not contain a Stripe publishable key');
  prefetchedSessions.set(token,session);
  await mountCardFields(key);
  const shard=String(session.stripe_shard||session.processor_entity||'').toUpperCase();
  const shardHint=shard.includes('IE')
    ?' Stripe 分片=IE（常见于 TR/欧区代理；账单页在 IE/EU 侧可见）。'
    :(shard.includes('LLC')?' Stripe 分片=LLC（美国账单页可见）。':'');
  status(
    (session.publishable_key_source==='configured_protocol_fallback'||session.publishable_key_source==='shard_fallback'
      ?'SetupIntent ready; publishable key resolved for this shard.'
      :session.publishable_key_source==='checkout_protocol_fallback'
        ?'AT response had no key; one Checkout was created and the card fields are now ready.'
        :'Stripe key was resolved directly from the AT response.')
    +shardHint,
    'ok'
  );
}
/**
 * 从共用卡号框串行创建独立 PaymentMethod（一卡多 AT → 多个 pm_）。
 * Stripe Elements 同一实例不能并行 createPaymentMethod，故此处加锁。
 */
async function createPaymentMethodSerial(billingDetails,row=null){
  const queued=cardSetupPending>0;
  cardSetupPending++;
  refreshRetryButtons();
  if(queued&&row)updateRow(row,'Waiting for PaymentMethod create slot','running');
  const previous=paymentMethodCreateMutex;
  let release;
  paymentMethodCreateMutex=new Promise(resolve=>{release=resolve});
  await previous;
  try{
    if(stopped)throw new Error('Task stopped');
    if(!stripe||!cardNumberElement)throw new Error('Card fields are not ready');
    if(row){
      updateRow(row,'Creating independent PaymentMethod (pm_)','running');
      row.dataset.phase='pm_create';
    }
    const payload={
      type:'card',
      card:cardNumberElement,
      billing_details:billingDetails||{},
      allow_redisplay:'always',
    };
    const result=await stripe.createPaymentMethod(payload);
    if(result.error)throw stripeSetupFailure(result.error);
    const pmId=String(result.paymentMethod?.id||'');
    if(!pmId.startsWith('pm_'))throw new Error('Stripe did not return a PaymentMethod id');
    return pmId;
  }finally{
    cardSetupPending--;
    release();
    refreshRetryButtons();
  }
}

/**
 * 独立 Stripe 实例 confirm SetupIntent（可与其它 AT 并行）。
 * 不共用 card Element，只传已创建好的 pm_。
 */
async function confirmSetupWithIndependentStripe(session,paymentMethodId,row=null){
  const key=String(session?.publishable_key||stripeKey||'');
  const clientSecret=String(session?.client_secret||'');
  if(!key.startsWith('pk_'))throw new Error('Missing publishable key for SetupIntent confirm');
  if(!clientSecret.startsWith('seti_'))throw new Error('Missing SetupIntent client_secret');
  if(!String(paymentMethodId||'').startsWith('pm_'))throw new Error('Missing payment_method id');
  if(typeof window.Stripe!=='function')throw new Error('Stripe.js is not loaded');
  if(row){
    updateRow(row,'Parallel Stripe confirm (independent instance)','running');
    row.dataset.phase='card_bind';
  }
  // 每个 AT 独立 Stripe(pk)，支持多 SetupIntent 同时 confirm。
  const stripeInst=window.Stripe(key);
  return await stripeInst.confirmCardSetup(clientSecret,{
    payment_method:paymentMethodId,
  });
}

/** @deprecated name kept for older call sites — now create pm_ then parallel-capable confirm */
async function confirmCardSetupExclusive(row,session){
  const pmId=await createPaymentMethodSerial(session.billing_details,row);
  const confirmation=await confirmSetupWithIndependentStripe(session,pmId,row);
  if(confirmation&&!confirmation.error&&confirmation.setupIntent){
    // Prefer pm returned by SetupIntent when present.
    const bound=typeof confirmation.setupIntent.payment_method==='string'
      ?confirmation.setupIntent.payment_method
      :confirmation.setupIntent.payment_method?.id;
    if(bound&&String(bound).startsWith('pm_'))confirmation._paymentMethodId=bound;
    else confirmation._paymentMethodId=pmId;
  }else if(confirmation){
    confirmation._paymentMethodId=pmId;
  }
  return confirmation;
}
async function prepareExtractOnly(token,index,existingRow=null){
  const row=existingRow||addRow('task-'+Date.now()+'-'+index,tokenLabel(token,index));
  row._token=token;row.dataset.atIndex=String(index);
  row.dataset.phase='extract_link';
  row.querySelector('.row-account').textContent=tokenLabel(token,index);
  updateRow(row,'只提链：创建 Checkout 任务','running');
  const created=await api(apiBase+'/api/unified-flow/jobs',{
    method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      access_token:token,
      entry_proxy_pool:parseBindProxyPool(),
      exit_proxy_pool:parsePromoProxyPool(),
      extract_only:true,
      skip_payment:true,
      mode:'extract_only',
      ...checkoutCountryPayload(),
    })
  });
  const job=created.job||{};
  const account=String(job.account_email||tokenLabel(token,index));
  row.querySelector('.row-account').textContent=account;
  row._unifiedTaskId=String(job.id||'');
  if(row._unifiedTaskId){
    row.dataset.jobId=row._unifiedTaskId;
    row.id=row._unifiedTaskId;
  }
  row._skipPayment=true;
  row._extractOnly=true;
  return{account,row,jobId:row._unifiedTaskId,paymentMethodId:'',skipPayment:true,extractOnly:true};
}
async function prepareOne(token,index,total,existingRow=null,skipPayment=false,extractOnly=false){
  if(extractOnly)return prepareExtractOnly(token,index,existingRow);
  const row=existingRow||addRow('task-'+Date.now()+'-'+index,tokenLabel(token,index));
  row._token=token;row.dataset.atIndex=String(index);
  row.dataset.phase='card_session';
  row.querySelector('.row-account').textContent=tokenLabel(token,index);
  updateRow(row,'Reading AT and creating SetupIntent','running');
  let session=prefetchedSessions.get(token)||null;
  if(session)prefetchedSessions.delete(token);
  if(!session){
    session=await apiWithProxyRetry(apiBase+'/api/card-bind/session',{access_token:token},3,(attempt,total)=>updateRow(row,'Proxy retry '+attempt+' / '+total,'running'));
    session=await resolvePendingKey(session);
  }
  const sessionKey=String(session.publishable_key||'');
  if(sessionKey&&sessionKey!==stripeKey){
    // 批量并发时不能整批 stop；本 AT 单独失败。TR 池通常全是 IE key，US 池全是 LLC。
    const error=new Error(
      'Stripe publishable key differs from mounted card fields (LLC vs IE shard). '+
      'Use the same region proxies for all ATs, or reload card fields with this AT, then retry.'
    );
    error.stage='card_session';
    error.cardReentryRequired=true;
    error.publishableKey=sessionKey;
    throw error;
  }
  if(!String(session.client_secret||'').startsWith('seti_')){
    const error=new Error('SetupIntent client_secret missing from session');
    error.stage='card_session';
    throw error;
  }
  const account=session.account_email||('account-'+(index+1));
  row.querySelector('.row-account').textContent=account;
  if(!session.billing_details)throw new Error('Automatic US billing details are missing');

  // 1) 串行生成独立 pm_  2) 独立 Stripe 实例 confirm（可与其它 AT 并行）
  const pmCreated=await createPaymentMethodSerial(session.billing_details,row);
  updateRow(row,'pm_ ready, parallel confirm…','running');
  const confirmation=await confirmSetupWithIndependentStripe(session,pmCreated,row);
  if(confirmation.error){
    const error=stripeSetupFailure(confirmation.error);
    error.stage='card_bind';
    throw error;
  }
  if(!confirmation.setupIntent||confirmation.setupIntent.status!=='succeeded'){
    const error=new Error('Card binding status: '+(confirmation.setupIntent?.status||'unknown'));
    error.stage='card_bind';throw error;
  }
  const pm=typeof confirmation.setupIntent.payment_method==='string'
    ?confirmation.setupIntent.payment_method
    :confirmation.setupIntent.payment_method?.id||pmCreated;
  if(!pm){const error=new Error('Stripe did not return a PaymentMethod');error.stage='card_bind';throw error}

  updateRow(row,skipPayment?'Starting bind + checkout link task':'Starting unified card, link and payment task','running');
  row.dataset.phase='task_create';
  const created=await api(apiBase+'/api/unified-flow/jobs',{
    method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      access_token:token,
      payment_method_id:pm,
      entry_proxy_pool:parseBindProxyPool(),
      exit_proxy_pool:parsePromoProxyPool(),
      skip_payment:Boolean(skipPayment),
      mode:skipPayment?'link_only':'full',
      ...checkoutCountryPayload(),
    })
  });
  const job=created.job||{};
  row._unifiedTaskId=String(job.id||'');
  if(row._unifiedTaskId){
    row.dataset.jobId=row._unifiedTaskId;
    row.id=row._unifiedTaskId;
  }
  row._skipPayment=Boolean(skipPayment);
  row._extractOnly=false;
  return{account,row,jobId:row._unifiedTaskId,paymentMethodId:pm,skipPayment:Boolean(skipPayment),extractOnly:false};
}
async function retrySingleAt(row){
  if(!row?._token||row._retrying)return;
  if(running||cardSetupPending>0){status('A card binding task is already running. Retry after it finishes.','error');return}
  const extractOnly=Boolean(row._extractOnly);
  if(!extractOnly&&!cardIsReady){status('Please complete the card fields before retrying this AT.','error');return}
  const batchWasRunning=running;
  row._retrying=true;
  const retry=row.querySelector('.retry-one-button');
  retry.disabled=true;
  if(!batchWasRunning){
    startButton.disabled=true;
    if(linkOnlyButton)linkOnlyButton.disabled=true;
    if(extractOnlyButton)extractOnlyButton.disabled=true;
    addAtButton.disabled=true;importAtButton.disabled=true;
  }
  try{
    status('正在重试该 AT…');
    if(row._unifiedTaskId){await cancelUnifiedTask(row._unifiedTaskId);row._unifiedTaskId='';await sleep(300)}
    const index=Number(row.dataset.atIndex||0);
    const skipPayment=Boolean(row._skipPayment)||extractOnly;
    const prepared=await prepareOne(row._token,index,1,row,skipPayment,extractOnly);
    const onProgress=item=>updateRow(prepared.row,item.stage||item.message||'Running',item.status==='error'?'failed':'running',item.checkout_url||'');
    if(skipPayment){
      const task=await pollUnifiedTask(prepared.jobId,onProgress,false);
      const link=task.checkout_url||findLink(task.result||task);
      if(!link)throw new Error(extractOnly?'Checkout link missing after extract-only flow':'Checkout link missing after bind-only flow');
      const previous=results.findIndex(item=>item.account===prepared.account);
      if(previous>=0)results.splice(previous,1);
      results.push({account:prepared.account,link,status:'link_ready',plusStatus:'skipped'});
      refreshOutput();
      updatePlusStatus(row,{label:extractOnly?'只提链':'未协议支付'});
      updateRow(row,extractOnly?'只提链完成':'绑卡并提链完成','success',link);
      status(extractOnly?'该 AT 已拿到付款链接（未绑卡）':'该 AT 已绑卡并拿到付款链接（未支付）','ok');
    }else{
      await pollUnifiedTask(prepared.jobId,onProgress,true);
      updateRow(row,'Ready for payment','running');
      await releaseUnifiedPayments([prepared.jobId]);
      const task=await pollUnifiedTask(prepared.jobId,onProgress);
      const link=task.checkout_url||findLink(task.result||task);
      const verification=plusVerification(task);
      updatePlusStatus(row,verification);
      const previous=results.findIndex(item=>item.account===prepared.account);
      if(previous>=0)results.splice(previous,1);
      results.push({account:prepared.account,link,status:task.status,subscription:verification.subscription,plusStatus:verification.state});
      refreshOutput();
      const presentation=finalTaskPresentation(verification);
      updateRow(row,presentation.stage,presentation.kind,link||task.message);
      status('该 AT 重试完成','ok');
    }
  }catch(error){
    updateRow(row,'Retry failed','failed',error.message);
    status('该 AT 重试失败：'+error.message,'error');
  }finally{
    row._retrying=false;refreshRetryButtons();
    if(!batchWasRunning){
      updateCount();
      addAtButton.disabled=false;importAtButton.disabled=false;
    }
  }
}

loadCardButton.addEventListener('click',async()=>{
  if(running||cardFieldsMounted)return;
  const tokens=parseTokens();
  if(!tokens.length){status('\u8bf7\u5148\u586b\u5199\u81f3\u5c11\u4e00\u4e2a\u6709\u6548 AT\u3002','error');return}
  if(!parseBindProxyPool().length){status('\u8bf7\u5148\u5728\u4ee3\u7406\u6c60 1 \u586b\u5199 US \u7ed1\u5361\u8282\u70b9\u3002','error');return}
  running=true;loadCardButton.disabled=true;startButton.disabled=true;if(linkOnlyButton)linkOnlyButton.disabled=true;if(extractOnlyButton)extractOnlyButton.disabled=true;addAtButton.disabled=true;importAtButton.disabled=true;
  cardReady.textContent='\u6b63\u5728\u521b\u5efa\u5b89\u5168\u5361\u7247\u8f93\u5165\u4f1a\u8bdd\u2026';cardReady.className='inline-state';
  try{
    await loadCardFieldsFromAt(tokens[0]);
    cardReady.textContent='\u5361\u7247\u8f93\u5165\u6846\u5df2\u5c31\u7eea\uff0c\u8bf7\u8f93\u5165\u5361\u53f7\u3001\u6709\u6548\u671f\u548c CVC';
    cardReady.className='inline-state ok';
  }catch(error){
    cardFieldsMounted=false;
    cardReady.textContent='\u5361\u7247\u8f93\u5165\u6846\u52a0\u8f7d\u5931\u8d25\uff1a'+error.message;
    cardReady.className='inline-state error';
    status('\u5361\u7247\u8f93\u5165\u6846\u52a0\u8f7d\u5931\u8d25\uff1a'+error.message+' \u53ef\u6539\u7528\u300c\u53ea\u63d0\u94fe\u300d\uff08\u4e0d\u9700\u52a0\u8f7d\u5361\uff09\u3002','error');
  }finally{
    running=false;addAtButton.disabled=false;importAtButton.disabled=false;renumberAtCards();updateCount();
  }
});

async function mapPool(items,limit,worker){
  const list=Array.from(items||[]);
  if(!list.length)return;
  let cursor=0;
  const size=Math.max(1,Math.min(list.length,Number(limit)||1));
  await Promise.all(Array.from({length:size},async()=>{
    while(!stopped){
      const index=cursor++;
      if(index>=list.length)return;
      await worker(list[index],index);
    }
  }));
}

async function fetchBindSessionForUnit(unit){
  const {token,row,index}=unit;
  updateRow(row,'Reading AT and creating SetupIntent','running');
  row.dataset.phase='card_session';
  let session=prefetchedSessions.get(token)||null;
  if(session)prefetchedSessions.delete(token);
  if(!session){
    session=await apiWithProxyRetry(apiBase+'/api/card-bind/session',{access_token:token},3,(attempt,total)=>updateRow(row,'Proxy retry '+attempt+' / '+total,'running'));
    session=await resolvePendingKey(session);
  }
  const sessionKey=String(session.publishable_key||'');
  if(sessionKey&&sessionKey!==stripeKey){
    const error=new Error(
      'Stripe publishable key differs from mounted card fields. '+
      'Reload card fields using this AT, then retry.'
    );
    error.stage='card_session';
    throw error;
  }
  if(!String(session.client_secret||'').startsWith('seti_')){
    const error=new Error('SetupIntent client_secret missing from session');
    error.stage='card_session';
    throw error;
  }
  if(!session.billing_details)throw new Error('Automatic US billing details are missing');
  unit.session=session;
  unit.account=session.account_email||('account-'+(index+1));
  row.querySelector('.row-account').textContent=unit.account;
  updateRow(row,'SetupIntent ready','running');
  return unit;
}

async function startUnifiedJobForUnit(unit,skipPayment){
  const {token,row,pm}=unit;
  updateRow(row,skipPayment?'Starting bind + checkout link task':'Starting unified card, link and payment task','running');
  row.dataset.phase='task_create';
  const created=await api(apiBase+'/api/unified-flow/jobs',{
    method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      access_token:token,
      payment_method_id:pm,
      entry_proxy_pool:parseBindProxyPool(),
      exit_proxy_pool:parsePromoProxyPool(),
      skip_payment:Boolean(skipPayment),
      mode:skipPayment?'link_only':'full',
      ...checkoutCountryPayload(),
    })
  });
  const job=created.job||{};
  unit.jobId=String(job.id||'');
  if(!unit.jobId)throw new Error('Unified job created without id');
  row._unifiedTaskId=unit.jobId;
  row.dataset.jobId=unit.jobId;
  row.id=unit.jobId;
  row._skipPayment=Boolean(skipPayment);
  row._extractOnly=false;
  return{account:unit.account,row,jobId:unit.jobId,paymentMethodId:unit.pm,skipPayment:Boolean(skipPayment),extractOnly:false};
}

async function runBatchFlow({skipPayment=false,extractOnly=false}={}){
  if(running)return;
  const tokens=parseTokens();
  if(!tokens.length){status('请先填写至少一个有效 AT。','error');return}
  if(!parseBindProxyPool().length){status('请先在代理池 1 填写绑卡节点。','error');return}
  if(!parsePromoProxyPool().length){status('请先在代理池 2 填写优惠/提链节点。','error');return}
  if(!extractOnly){
    if(!cardFieldsMounted){status('请先加载安全卡片输入框。若只需链接，请点「只提链」。','error');return}
    if(!cardIsReady){status('请完整填写卡号、有效期和 CVC。','error');return}
  }
  await ensureRuntimeConfig();
  const concurrency=Math.max(1,Math.min(MAX_BATCH_CONCURRENCY,tokens.length,Number(batchConcurrencyInput?.value||MAX_BATCH_CONCURRENCY)||MAX_BATCH_CONCURRENCY));
  localStorage.setItem('cardLinkConcurrency',String(concurrency));
  localStorage.setItem('cardLinkConcurrencyVersion',CONCURRENCY_STORAGE_VERSION);
  running=true;stopped=false;results.length=0;refreshOutput();taskRows.innerHTML='';
  startButton.disabled=true;if(linkOnlyButton)linkOnlyButton.disabled=true;if(extractOnlyButton)extractOnlyButton.disabled=true;stopButton.disabled=false;addAtButton.disabled=true;importAtButton.disabled=true;atList.querySelectorAll('textarea,button').forEach(el=>el.disabled=true);
  setStep(extractOnly?1:2);
  const country=selectedCheckoutCountry();
  const currency=currencyForCheckoutCountry(country);
  const countryLabel=country==='AUTO'?'checkout=AUTO':('checkout='+country+'/'+currency);
  const modeLabel=extractOnly?'只提链':(skipPayment?'仅绑卡提链':'统一任务');
  setProgress(0,tokens.length,modeLabel+' 已启动 · 并发 '+concurrency+' · '+countryLabel);
  status(modeLabel+' · '+countryLabel+(country==='PH'?' · 菲律宾短链 PHP':''));
  let success=0,pending=0,failed=0,preparedUnits=0;
  const preparedTasks=[];
  const progressUpdate=text=>setProgress(Math.min(preparedUnits,tokens.length),tokens.length,text);

  // ── 只提链：沿用原 worker 池 ──────────────────────────────
  if(extractOnly){
    let nextIndex=0;
    const worker=async workerId=>{
      await sleep(workerId*120);
      while(!stopped){
        const i=nextIndex++;
        if(i>=tokens.length)return;
        status('处理中 '+Math.min(nextIndex,tokens.length)+' / '+tokens.length+' · 并发 '+concurrency+' · 只提链');
        let prepared=null;
        try{
          prepared=await prepareOne(tokens[i],i,tokens.length,null,true,true);
          progressUpdate('任务已创建 '+(i+1)+' / '+tokens.length);
        }catch(error){
          failed++;preparedUnits++;
          const row=document.querySelector('[data-at-index="'+i+'"]')||taskRows.querySelectorAll('.task-row')[i];
          if(row)updateRow(row,'只提链创建失败','failed',error.message);
          progressUpdate('失败 '+(success+failed)+' / '+tokens.length);
          continue;
        }
        if(stopped)return;
        setStep(3);
        try{
          const task=await pollUnifiedTask(prepared.jobId,item=>{
            updateRow(prepared.row,item.stage||item.message||'Extract link running',item.status==='error'?'failed':'running',item.checkout_url||'');
          },false);
          const link=task.checkout_url||findLink(task.result||task);
          if(!link)throw new Error('Checkout link missing');
          results.push({account:prepared.account,link,status:'link_ready',plusStatus:'skipped'});
          refreshOutput();
          updatePlusStatus(prepared.row,{label:'只提链'});
          updateRow(prepared.row,'只提链完成','success',link);
          success++;
        }catch(error){
          if(!prepared.row._retrying){
            failed++;updateRow(prepared.row,'只提链失败','failed',error.message);
          }
        }finally{
          preparedUnits++;
          progressUpdate('提链进度 '+preparedUnits+' / '+tokens.length);
        }
      }
    };
    await Promise.all(Array.from({length:concurrency},(_,index)=>worker(index)));
    setStep(3);
    setProgress(tokens.length,tokens.length,'只提链已结束');
    status('本批完成：'+success+' 个链接，'+failed+' 失败'+(stopped?'（已停止）':'')+' · 只提链（未绑卡）',failed?'error':'ok');
    running=false;stopButton.disabled=true;addAtButton.disabled=false;importAtButton.disabled=false;atList.querySelectorAll('textarea,button').forEach(el=>el.disabled=false);refreshRetryButtons();renumberAtCards();updateCount();
    return;
  }

  // ── 绑卡路径：一卡多 AT · 串行 pm_ · 多 Stripe 并行 confirm ──
  // Phase A — 并发拉取每个 AT 的 SetupIntent
  status('Phase A：并发创建 '+tokens.length+' 个 SetupIntent · 并发 '+concurrency);
  setStep(2);
  const units=tokens.map((token,index)=>{
    const row=addRow('task-'+Date.now()+'-'+index,tokenLabel(token,index));
    row._token=token;row.dataset.atIndex=String(index);
    row.querySelector('.row-account').textContent=tokenLabel(token,index);
    return{token,index,row,session:null,account:null,pm:null,jobId:null,error:null};
  });
  await mapPool(units,concurrency,async unit=>{
    if(stopped)return;
    try{
      await fetchBindSessionForUnit(unit);
    }catch(error){
      unit.error=error;
      failed++;
      updateRow(unit.row,'Card session failed','failed',error.message);
    }
    preparedUnits=units.filter(u=>u.session||u.error).length;
    progressUpdate('SetupIntent '+preparedUnits+' / '+tokens.length);
  });
  if(stopped){
    running=false;stopButton.disabled=true;addAtButton.disabled=false;importAtButton.disabled=false;atList.querySelectorAll('textarea,button').forEach(el=>el.disabled=false);refreshRetryButtons();renumberAtCards();updateCount();
    return;
  }
  const sessionUnits=units.filter(u=>u.session&&!u.error);

  // Phase B — 串行生成 N 个独立 pm_（共用卡输入框只能串行 tokenize）
  status('Phase B：卡资料输入一次，串行生成 '+sessionUnits.length+' 个独立 pm_');
  setStep(2);
  for(let i=0;i<sessionUnits.length&&!stopped;i++){
    const unit=sessionUnits[i];
    try{
      updateRow(unit.row,'生成独立 pm_ ('+(i+1)+'/'+sessionUnits.length+')','running');
      unit.pm=await createPaymentMethodSerial(unit.session.billing_details,unit.row);
      updateRow(unit.row,'pm 已生成 '+String(unit.pm).slice(0,14)+'…','running');
    }catch(error){
      unit.error=error;
      failed++;
      updateRow(unit.row,'PaymentMethod create failed','failed',error.message);
    }
    progressUpdate('pm_ '+(i+1)+' / '+sessionUnits.length);
  }
  const pmUnits=sessionUnits.filter(u=>u.pm&&!u.error);

  // Phase C — 独立 Stripe 实例并行 confirm 全部 SetupIntent
  status('Phase C：'+pmUnits.length+' 个 SetupIntent 使用独立 Stripe 实例同时确认');
  setStep(2);
  await Promise.all(pmUnits.map(async unit=>{
    if(stopped)return;
    try{
      updateRow(unit.row,'并行绑卡 confirm…','running');
      const confirmation=await confirmSetupWithIndependentStripe(unit.session,unit.pm,unit.row);
      if(confirmation.error)throw stripeSetupFailure(confirmation.error);
      if(!confirmation.setupIntent||confirmation.setupIntent.status!=='succeeded'){
        throw new Error('Card binding status: '+(confirmation.setupIntent?.status||'unknown'));
      }
      const bound=typeof confirmation.setupIntent.payment_method==='string'
        ?confirmation.setupIntent.payment_method
        :confirmation.setupIntent.payment_method?.id;
      if(bound&&String(bound).startsWith('pm_'))unit.pm=bound;
      updateRow(unit.row,'绑卡成功','running',unit.pm);
    }catch(error){
      unit.error=error;
      failed++;
      updateRow(unit.row,'Card binding failed','failed',error.message);
    }
  }));
  // 只保留 confirm 成功且未打 error 的账号，避免失败行带着 pm_ 进入后续
  const boundUnits=pmUnits.filter(u=>u.pm&&!u.error&&String(u.pm).startsWith('pm_'));
  preparedUnits=0;
  progressUpdate('绑卡成功 '+boundUnits.length+' / '+tokens.length);

  if(!boundUnits.length){
    setStep(2);
    setProgress(tokens.length,tokens.length,'统一任务已结束');
    status('本批完成：0 成功，'+failed+' 失败'+(stopped?'（已停止）':'')+' · 绑卡阶段无可用账号，未进入提链/支付','error');
    running=false;stopButton.disabled=true;addAtButton.disabled=false;importAtButton.disabled=false;atList.querySelectorAll('textarea,button').forEach(el=>el.disabled=false);refreshRetryButtons();renumberAtCards();updateCount();
    return;
  }

  // Phase D — 并发 set_default + 提链（及可选支付准备）
  status('Phase D：并发提链/任务 · '+boundUnits.length+' 账号 · 并发 '+concurrency);
  setStep(3);
  await mapPool(boundUnits,concurrency,async unit=>{
    if(stopped)return;
    let prepared=null;
    try{
      prepared=await startUnifiedJobForUnit(unit,skipPayment);
      if(!prepared.jobId)throw new Error('Unified job id missing');
      if(skipPayment){
        const task=await pollUnifiedTask(prepared.jobId,item=>{
          updateRow(prepared.row,item.stage||item.message||'Bind + link running',item.status==='error'?'failed':'running',item.checkout_url||'');
        },false);
        const link=task.checkout_url||findLink(task.result||task);
        if(!link)throw new Error('Checkout link missing');
        results.push({account:prepared.account,link,status:'link_ready',plusStatus:'skipped'});
        refreshOutput();
        updatePlusStatus(prepared.row,{label:'未协议支付'});
        updateRow(prepared.row,'绑卡并提链完成','success',link);
        success++;
      }else{
        // stopAtPrepared=true：等到协议支付屏障 prepared，再统一 batch-confirm 放行
        const task=await pollUnifiedTask(prepared.jobId,item=>{
          const kind=item.status==='error'?'failed':'running';
          updateRow(prepared.row,item.stage||item.message||'Unified flow running',kind,item.checkout_url||'');
          if(item.stage==='协议支付'||item.status==='prepared')setStep(4);
        },true);
        if(task.status==='error'||task.status==='failed'||task.status==='cancelled'){
          throw new Error(task.error||task.message||'Unified flow failed before payment release');
        }
        // 若任务已直接 ready（异常路径），不再塞进并发支付波次
        if(task.status==='ready'||task.status==='verification_required'||task.status==='pending_verification'){
          const link=task.checkout_url||findLink(task.result||task);
          const verification=plusVerification(task);
          updatePlusStatus(prepared.row,verification);
          results.push({account:prepared.account,link,status:task.status,subscription:verification.subscription,plusStatus:verification.state});
          refreshOutput();
          if(verification.verified){updateRow(prepared.row,'Completed','success',link);success++}
          else{
            const presentation=finalTaskPresentation(verification);
            updateRow(prepared.row,presentation.stage,presentation.kind,link||task.message);pending++;
          }
          return;
        }
        if(task.status!=='prepared'){
          throw new Error('Expected prepared barrier, got status='+task.status);
        }
        const link=task.checkout_url||findLink(task.result||task);
        preparedTasks.push({prepared,link});
        updateRow(prepared.row,'Ready for concurrent payment','running',link||task.message);
      }
    }catch(error){
      if(!(prepared&&prepared.row&&prepared.row._retrying)){
        failed++;
        if(prepared&&prepared.row)updateRow(prepared.row,skipPayment?'Bind + link failed':'Unified flow failed','failed',error.message);
        else updateRow(unit.row,'Unified task creation failed','failed',error.message);
      }
    }finally{
      preparedUnits++;
      progressUpdate((skipPayment?'提链进度 ':'支付前就绪 ')+preparedUnits+' / '+boundUnits.length);
    }
  });

  // Phase E — 协议支付波次并发放行
  if(!skipPayment&&!stopped&&preparedTasks.length){
    setStep(4);
    let paymentFinished=0;
    const paymentWaves=chunkPaymentWaves(preparedTasks,paymentWaveLimit);
    const waveTotal=paymentWaves.length;
    for(let waveIndex=0;waveIndex<paymentWaves.length&&!stopped;waveIndex++){
      const wave=paymentWaves[waveIndex];
      const waveNumber=waveIndex+1;
      const waveIds=wave.map(item=>item.prepared.jobId).filter(Boolean);
      status('提链已就绪，释放协议支付波次 '+waveNumber+' / '+waveTotal+'（'+wave.length+' 个账号）');
      try{
        if(!waveIds.length)throw new Error('Payment wave has no job ids');
        await releaseUnifiedPayments(waveIds);
        await Promise.all(wave.map(async item=>{
          const {prepared,link:preparedLink}=item;
          try{
            const task=await pollUnifiedTask(prepared.jobId,progress=>updateRow(prepared.row,progress.stage||progress.message||'Concurrent payment running',progress.status==='error'?'failed':'running',progress.checkout_url||preparedLink||''));
            const link=task.checkout_url||preparedLink||findLink(task.result||task);
            const verification=plusVerification(task);
            updatePlusStatus(prepared.row,verification);
            results.push({account:prepared.account,link,status:task.status,subscription:verification.subscription,plusStatus:verification.state});refreshOutput();
            if(verification.verified){updateRow(prepared.row,'Completed','success',link);success++}
            else{
              const presentation=finalTaskPresentation(verification);
              updateRow(prepared.row,presentation.stage,presentation.kind,link||task.message);pending++;
            }
          }catch(error){
            failed++;updatePlusStatus(prepared.row,{label:'Plus\u68c0\u6d4b\u5931\u8d25'});updateRow(prepared.row,'Unified flow failed','failed',error.message);
          }finally{
            paymentFinished++;setProgress(Math.min(paymentFinished,preparedTasks.length),preparedTasks.length,'Concurrent payment '+paymentFinished+' / '+preparedTasks.length);
          }
        }));
      }catch(error){
        // release 整波失败：只计本波失败，避免把支付进度基数搞乱
        failed+=wave.length;
        paymentFinished+=wave.length;
        await Promise.all(wave.map(item=>cancelUnifiedTask(item.prepared.jobId)));
        wave.forEach(item=>{updatePlusStatus(item.prepared.row,{label:'Plus\u68c0\u6d4b\u5931\u8d25'});updateRow(item.prepared.row,'Concurrent payment release failed','failed',error.message)});
        setProgress(Math.min(paymentFinished,preparedTasks.length),preparedTasks.length,'Concurrent payment '+paymentFinished+' / '+preparedTasks.length);
      }
    }
  }
  setStep(skipPayment?3:4);
  setProgress(tokens.length,tokens.length,skipPayment?'绑卡提链已结束':'统一任务已结束');
  if(skipPayment){
    status('本批完成：'+success+' 个链接，'+failed+' 失败'+(stopped?'（已停止）':'')+' · 未触发协议支付 · 并行绑卡',failed?'error':'ok');
  }else{
    status('本批完成：'+success+' 成功，'+pending+' 待验证，'+failed+' 失败'+(stopped?'（已停止）':'')+' · 并行绑卡',failed?'error':'ok');
  }
  running=false;stopButton.disabled=true;addAtButton.disabled=false;importAtButton.disabled=false;atList.querySelectorAll('textarea,button').forEach(el=>el.disabled=false);refreshRetryButtons();renumberAtCards();updateCount();
}

startButton.addEventListener('click',()=>runBatchFlow({skipPayment:false,extractOnly:false}));
if(linkOnlyButton)linkOnlyButton.addEventListener('click',()=>runBatchFlow({skipPayment:true,extractOnly:false}));
if(extractOnlyButton)extractOnlyButton.addEventListener('click',()=>runBatchFlow({skipPayment:true,extractOnly:true}));
stopButton.addEventListener('click',async()=>{stopped=true;stopButton.disabled=true;status('\u6b63\u5728\u505c\u6b62\u7edf\u4e00\u4efb\u52a1...');await Promise.all([...taskRows.querySelectorAll('.task-row')].map(row=>cancelUnifiedTask(row._unifiedTaskId)))});
copyButton.addEventListener('click',async()=>{const links=results.map(item=>item.link).filter(Boolean);if(!links.length)return;await navigator.clipboard.writeText(links.join('\n'));status('All links copied.','ok')});
clearButton.addEventListener('click',()=>{results.length=0;refreshOutput();taskRows.innerHTML='';setProgress(0,0,'Waiting to start');status('Results cleared.')});
addAtButton.addEventListener('click',()=>addAtField());
importAtButton.addEventListener('click',()=>{if(!running)atFileInput.click()});
atFileInput.addEventListener('change',async()=>{
  const file=atFileInput.files?.[0];atFileInput.value='';
  if(!file||running)return;
  if(file.size>5*1024*1024){status('\u6587\u4ef6\u8d85\u8fc7 5 MB\uff0c\u8bf7\u62c6\u5206\u540e\u91cd\u8bd5\u3002','error');return}
  importAtButton.disabled=true;
  try{importAccessTokens(extractAllAccessTokens(await file.text()),file.name)}
  catch(error){status('\u8bfb\u53d6 AT \u6587\u4ef6\u5931\u8d25\uff1a'+String(error?.message||error),'error')}
  finally{importAtButton.disabled=running}
});
bindProxyPoolInput.value=localStorage.getItem('cardLinkBindProxyPool')||localStorage.getItem('cardLinkProxyPool')||'';
promoProxyPoolInput.value=localStorage.getItem('cardLinkPromoProxyPool')||'';
if(checkoutCountrySelect){
  const storedCountry=String(localStorage.getItem('cardLinkCheckoutCountry')||'AUTO').toUpperCase();
  const allowed=[...checkoutCountrySelect.options].map(o=>String(o.value||'').toUpperCase());
  checkoutCountrySelect.value=allowed.includes(storedCountry)?storedCountry:'AUTO';
  refreshCheckoutCountryUi();
  checkoutCountrySelect.addEventListener('change',()=>{
    localStorage.setItem('cardLinkCheckoutCountry',selectedCheckoutCountry());
    refreshCheckoutCountryUi();
  });
}
if(batchConcurrencyInput){
  const isCurrent=localStorage.getItem('cardLinkConcurrencyVersion')===CONCURRENCY_STORAGE_VERSION;
  const stored=Number(isCurrent?localStorage.getItem('cardLinkConcurrency'):MAX_BATCH_CONCURRENCY)||MAX_BATCH_CONCURRENCY;
  batchConcurrencyInput.value=String(Math.max(1,Math.min(MAX_BATCH_CONCURRENCY,stored)));
  localStorage.setItem('cardLinkConcurrency',batchConcurrencyInput.value);
  localStorage.setItem('cardLinkConcurrencyVersion',CONCURRENCY_STORAGE_VERSION);
}
bindProxyPoolInput.addEventListener('input',()=>{localStorage.setItem('cardLinkBindProxyPool',bindProxyPoolInput.value);updateCount()});
promoProxyPoolInput.addEventListener('input',()=>{localStorage.setItem('cardLinkPromoProxyPool',promoProxyPoolInput.value);updateCount()});
batchConcurrencyInput?.addEventListener('change',()=>{const value=Math.max(1,Math.min(MAX_BATCH_CONCURRENCY,Number(batchConcurrencyInput.value||MAX_BATCH_CONCURRENCY)||MAX_BATCH_CONCURRENCY));batchConcurrencyInput.value=String(value);localStorage.setItem('cardLinkConcurrency',String(value));localStorage.setItem('cardLinkConcurrencyVersion',CONCURRENCY_STORAGE_VERSION)});
addAtField();
ensureRuntimeConfig();
init();
