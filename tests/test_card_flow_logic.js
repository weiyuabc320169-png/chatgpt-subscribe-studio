'use strict';

const assert=require('node:assert/strict');
const {chunkPaymentWaves,classifyPlus}=require('../static/card-flow-logic.js');

const waves=chunkPaymentWaves(Array.from({length:500},(_value,index)=>index),200);
assert.deepEqual(waves.map(wave=>wave.length),[200,200,100]);

assert.equal(classifyPlus({
  status:'ready',
  result:{subscription:{verified:true,verification_state:'plus',http_status:200,plan_type:'plus'}},
}).state,'plus');

assert.equal(classifyPlus({
  status:'pending_verification',
  result:{subscription:{verified:false,verification_state:'not_plus',http_status:200,plan_type:'free'}},
}).state,'not_plus');

assert.equal(classifyPlus({
  status:'pending_verification',
  result:{subscription:{verified:false,verification_state:'unknown',http_status:200,plan_type:'free'}},
}).state,'unknown');

assert.equal(classifyPlus({status:'verification_required',result:{}}).state,'verification_required');
assert.equal(classifyPlus({status:'pending_verification',result:{}}).state,'pending');

console.log('PAYMENT_WAVES='+waves.map(wave=>wave.length).join('/'));
console.log('PLUS_CLASSIFIER=plus/not_plus/unknown/verification_required/pending');
