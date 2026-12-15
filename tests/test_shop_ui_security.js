'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..');
const adminHtml = fs.readFileSync(path.join(root, 'admin.html'), 'utf8');
const loginHtml = fs.readFileSync(path.join(root, 'login.html'), 'utf8');
const consoleHtml = fs.readFileSync(path.join(root, 'console.html'), 'utf8');
const checkoutHtml = fs.readFileSync(path.join(root, 'shop.html'), 'utf8');
const upgradeHtml = fs.readFileSync(path.join(root, 'upgrade.html'), 'utf8');

function scriptFrom(html, name) {
  const match = html.match(/<script>([\s\S]*?)<\/script>/i);
  assert.ok(match, `${name} has an inline script`);
  new vm.Script(match[1], { filename: name });
  return match[1];
}

function functionFrom(script, name) {
  const marker = `function ${name}(`;
  const start = script.indexOf(marker);
  assert.notEqual(start, -1, `found ${name}`);
  const open = script.indexOf('{', start + marker.length);
  assert.notEqual(open, -1, `${name} has a body`);

  let depth = 0;
  let quote = '';
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let index = open; index < script.length; index++) {
    const character = script[index];
    const next = script[index + 1];
    if (lineComment) {
      if (character === '\n') lineComment = false;
      continue;
    }
    if (blockComment) {
      if (character === '*' && next === '/') { blockComment = false; index++; }
      continue;
    }
    if (quote) {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === quote) quote = '';
      continue;
    }
    if (character === '/' && next === '/') { lineComment = true; index++; continue; }
    if (character === '/' && next === '*') { blockComment = true; index++; continue; }
    if (character === '"' || character === "'" || character === '`') { quote = character; continue; }
    if (character === '{') depth++;
    if (character === '}' && --depth === 0) return script.slice(start, index + 1);
  }
  assert.fail(`unterminated ${name}`);
}

function evaluate(script, functions, globals = {}) {
  const context = { ...globals };
  const declarations = functions.map((name) => functionFrom(script, name)).join('\n');
  const exports = functions.map((name) => `this.${name} = ${name};`).join('\n');
  vm.runInNewContext(`${declarations}\n${exports}`, context);
  return context;
}

const adminScript = scriptFrom(adminHtml, 'admin.html');
const loginScript = scriptFrom(loginHtml, 'login.html');
const consoleScript = scriptFrom(consoleHtml, 'console.html');
assert.match(consoleHtml, /id="history-prev"/);
assert.match(consoleHtml, /id="history-next"/);
assert.match(consoleScript, /records\?limit=" \+ historyLimit \+ "&offset=" \+ historyOffset/);
assert.match(consoleScript, /page\.total_ledger/);

const admin = evaluate(adminScript, ['esc', 'renderUserRow', 'canResolvePayment', 'paymentResolutionActions']);
const consoleUi = evaluate(consoleScript, ['esc']);
const hostile = `"><img src=x onerror=alert(1)>`;
assert.equal(admin.esc(`&<>"'`), '&amp;&lt;&gt;&quot;&#39;');
assert.equal(consoleUi.esc(`&<>"'`), '&amp;&lt;&gt;&quot;&#39;');
assert.equal(admin.esc(null), '');

const row = admin.renderUserRow({
  id: `u' data-act='password`,
  email: hostile,
  note: `' data-note='x'><svg onload=alert(1)>`,
  credits: `0</b><img src=x onerror=alert(1)>`,
  task_count: 1,
  task_success: 1,
  task_failed: 0,
  charged_credits: 2,
  refunded_credits: 0,
  redeemed_credits: 4,
  created_at: 'today',
  last_login_at: 'today',
  status: 'active',
});
assert.ok(row.includes(`data-email='&quot;&gt;&lt;img src=x onerror=alert(1)&gt;'`));
assert.ok(row.includes(`data-note='&#39; data-note=&#39;x&#39;&gt;&lt;svg onload=alert(1)&gt;'`));
assert.ok(row.includes(`data-id='u&#39; data-act=&#39;password'`));
assert.ok(row.includes(`0&lt;/b&gt;&lt;img src=x onerror=alert(1)&gt;`));
assert.ok(!row.includes('<img') && !row.includes('<svg'));

for (const status of ['unknown', 'verification_required', 'pending_verification']) {
  assert.equal(admin.canResolvePayment(status, 'job-1'), true);
  const controls = admin.paymentResolutionActions({ job_id: `job' data-outcome='not_paid`, status });
  assert.ok(controls.includes("data-outcome='paid'"));
  assert.ok(controls.includes("data-outcome='not_paid'"));
  assert.ok(controls.includes("data-job-id='job&#39; data-outcome=&#39;not_paid'"));
  assert.ok(!controls.includes("data-job-id='job' data-outcome='not_paid'"));
}
for (const status of ['ready', 'error', 'running', 'pending']) {
  assert.equal(admin.canResolvePayment(status, 'job-1'), false);
  assert.equal(admin.paymentResolutionActions({ job_id: 'job-1', status }), '—');
}
assert.equal(admin.paymentResolutionActions({ job_id: '', status: 'unknown' }), '—');
assert.match(adminScript, /window\.confirm\(evidence/);
assert.match(adminScript, /action: "resolve_payment", job_id: jobId, outcome: outcome/);
assert.doesNotMatch(adminHtml, /data\.admin_password_source/);

const login = evaluate(loginScript, ['safeNextPath'], {
  window: { location: { origin: 'https://shop.example' } },
  URL,
});
for (const target of ['/console', '/console?tab=records&search=a%20b', '/path%2520segment']) {
  assert.equal(login.safeNextPath(target), target, `accepts local path ${target}`);
}
for (const target of [
  '//attacker.example/path',
  'https://attacker.example/path',
  'https://shop.example/console',
  'javascript:alert(1)',
  '/\\attacker.example',
  '/path\\to/page',
  '/%2f%2fattacker.example',
  '/%252f%252fattacker.example',
  '/%5c%5cattacker.example',
  '/%255c%255cattacker.example',
  '/path%0d%0aLocation:%20https://attacker.example',
  '/path\nsegment',
  '/%00path',
  '/%80path',
]) {
  assert.equal(login.safeNextPath(target), '/', `rejects unsafe path ${JSON.stringify(target)}`);
}

assert.match(adminHtml, /近期充值记录/);
assert.match(adminHtml, /近期积分流水/);
assert.match(adminHtml, /id="nu-password" type="password"/);
assert.match(adminScript, /page\.total_payments/);
assert.match(adminScript, /page\.total_ledger/);
assert.match(consoleHtml, /充值记录（每页最多 100 条）/);
assert.match(consoleHtml, /积分流水（与充值记录共用分页）/);
assert.match(consoleScript, /totals\.task_count/);
assert.match(consoleScript, /totals\.charged/);
assert.match(consoleScript, /totals\.refunded/);
assert.match(consoleScript, /totals\.redeemed/);
assert.match(consoleScript, /esc\(item\.credits_charged\)/);
assert.doesNotMatch(loginHtml, /任务失败会自动退回/);
assert.doesNotMatch(upgradeHtml, /可稍后重试或查订阅/);
assert.match(checkoutHtml, /待人工核账，勿重复付款/);
assert.match(upgradeHtml, /升级状态尚未确认。先查看扣款记录/);

console.log('SHOP_UI_SECURITY=html-escaping/redirect-validation/pagination/cumulative-totals');
