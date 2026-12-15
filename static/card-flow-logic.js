(function(root,factory){
  const logic=factory();
  root.CardFlowLogic=logic;
  if(typeof module==='object'&&module.exports)module.exports=logic;
})(typeof globalThis!=='undefined'?globalThis:this,function(){
  'use strict';

  function chunkPaymentWaves(items,limit){
    const values=Array.from(items||[]);
    const size=Math.max(1,Number(limit)||1);
    const waves=[];
    for(let offset=0;offset<values.length;offset+=size)waves.push(values.slice(offset,offset+size));
    return waves;
  }

  function subscriptionFromTask(task){
    const result=task&&typeof task.result==='object'&&task.result?task.result:{};
    const subscription=result.subscription||(task&&typeof task.subscription==='object'?task.subscription:null);
    return subscription&&typeof subscription==='object'?subscription:{};
  }

  function classifyPlus(task){
    const subscription=subscriptionFromTask(task);
    const taskStatus=String(task?.status||'').toLowerCase();
    const state=String(subscription.verification_state||'').toLowerCase();
    const httpStatus=Number(subscription.http_status||0);
    const hasHttpStatus=Object.prototype.hasOwnProperty.call(subscription,'http_status');
    if(taskStatus==='verification_required'||taskStatus==='challenge_required'){
      return{verified:false,state:'verification_required',label:'\u9700\u8981\u4eba\u673a\u9a8c\u8bc1',subscription};
    }
    if(subscription.verified===true){
      return{verified:true,state:'plus',label:'Plus\u5230\u8d26',subscription};
    }
    if(state==='unknown'||Boolean(subscription.error)||(hasHttpStatus&&httpStatus===0)||(httpStatus>0&&httpStatus!==200)){
      return{verified:false,state:'unknown',label:'Plus\u68c0\u6d4b\u5931\u8d25',subscription};
    }
    if(state==='not_plus'||(!state&&httpStatus===200&&Boolean(subscription.plan_type))){
      return{verified:false,state:'not_plus',label:'Plus\u672a\u5230\u8d26',subscription};
    }
    return{verified:false,state:'pending',label:'Plus\u5f85\u9a8c\u8bc1',subscription};
  }

  return Object.freeze({chunkPaymentWaves,classifyPlus});
});
