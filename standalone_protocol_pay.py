from __future__ import annotations
import base64
import importlib.util
import json
import os
import re
import sys
import time
import uuid
from typing import Any


def protocol_runtime_missing() -> list[str]:
 missing=[]
 for name in ("stripe_checkout","provider_checkout","ph_short_extractor"):
  try:
   found=importlib.util.find_spec(name) is not None
  except ValueError:
   found=name in sys.modules
  if not found:missing.append(name)
 try:
  import app as runtime_app
  if not callable(getattr(runtime_app,"sentinel_headers",None)):missing.append("app.sentinel_headers")
 except Exception:missing.append("app.sentinel_headers")
 return missing

RUNTIME_MISSING=protocol_runtime_missing()
protocol=None
if not RUNTIME_MISSING:
 import ph_checkout_protocol as protocol

UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:144.0) Gecko/20100101 Firefox/144.0"
def emit(message:str,level:str="info",phase:str="")->None:print(json.dumps({"type":"log","level":level,"message":message,"phase":phase},ensure_ascii=True),flush=True)
def resolve_billing(snapshot:dict[str,Any],billing_country:str)->dict[str,Any]:
 """Caller-supplied billing wins over the country-derived synthetic address.

 default_billing(billing_country) follows the Checkout country, so the PH
 low-price Checkout got a PH address and 12% VAT (982.14 -> 1100.00 PHP) and
 the card billing address was rewritten to Ayala Avenue, Makati.
 """
 provided=snapshot.get("billing_details") if isinstance(snapshot.get("billing_details"),dict) else {}
 address=provided.get("address") if isinstance(provided.get("address"),dict) else {}
 if address.get("country"):
  out=dict(provided);out["address"]=dict(address);return out
 return protocol.default_billing(billing_country,str(snapshot.get("email") or ""),real_random=True)


def saved_methods(snapshot:dict[str,Any])->list[str]:
 proxy=protocol.normalize_proxy(str(snapshot.get("proxy") or snapshot.get("checkout_proxy") or ""));http=protocol.build_identity_http(proxy,str(snapshot.get("user_agent") or UA));did=str(snapshot.get("checkout_device_id") or uuid.uuid4());protocol.install_cookies(http,dict(snapshot.get("session_cookies") or {}),did);aid=str(snapshot.get("chatgpt_account_id") or "")
 headers={"Authorization":f"Bearer {str(snapshot.get('access_token') or '')}","ChatGPT-Account-Id":aid,"OAI-Device-Id":did,"User-Agent":str(snapshot.get("user_agent") or UA),"Accept":"application/json","Origin":"https://chatgpt.com","Referer":"https://chatgpt.com/"}
 r=http.get("https://chatgpt.com/backend-api/payments/payment_methods",params={"account_id":aid},headers=headers,timeout=45)
 if r.status_code in {401,403}:raise RuntimeError(f"AT_INVALID_OR_EXPIRED: HTTP {r.status_code}")
 if r.status_code!=200:raise RuntimeError(f"PAYMENT_METHOD_QUERY_FAILED: HTTP {r.status_code}")
 try:b=r.json()
 except Exception as exc:raise RuntimeError("PAYMENT_METHOD_QUERY_NON_JSON") from exc
 items=b if isinstance(b,list) else ((b.get("data") or b.get("payment_methods") or []) if isinstance(b,dict) else [])
 return [str(x.get("id") or "") for x in items if isinstance(x,dict) and str(x.get("id") or "").startswith("pm_")]
def prepare(snapshot:dict[str,Any],proxies:list[str])->dict[str,Any]:
 last="";snapshot.setdefault("user_agent",UA)
 requested_method=str(snapshot.get("saved_payment_method_id") or "").strip()
 if requested_method and not requested_method.startswith("pm_"):raise ValueError("INVALID_PAYMENT_METHOD")
 for index,candidate in enumerate(proxies[:3],1):
  a=dict(snapshot);a["proxy"]=candidate;a["checkout_proxy"]=candidate
  if not (bool(snapshot.get("preserve_checkout_identity")) and index==1):a["checkout_device_id"]=str(uuid.uuid4());a["checkout_chatgpt_session_id"]=""
  else:emit(f"Reusing original Checkout identity: {str(snapshot.get('context_source') or 'context_store')}",phase="validate")
  try:
   emit(f"Preparing saved card route {index}/{min(3,len(proxies))}",phase="validate");methods=saved_methods(a)
   if not methods:raise RuntimeError("NO_SAVED_PAYMENT_METHOD: bind a card first")
   selected_method=requested_method or methods[0]
   if selected_method not in methods:raise RuntimeError("SAVED_PAYMENT_METHOD_ACCOUNT_MISMATCH: selected card is not attached to this account")
   proxy=protocol.normalize_proxy(candidate);http=protocol.build_identity_http(proxy,str(a.get("user_agent") or UA));did=str(a.get("checkout_device_id") or uuid.uuid4());protocol.install_cookies(http,dict(a.get("session_cookies") or {}),did)
   processor=str(a.get("processor_entity") or "openai_llc");session_id=str(a.get("checkout_session_id") or "")
   state=protocol.resolve_oaics_checkout(http,a,processor,session_id,did);pk=str(state.get("publishable_key") or "");amount,currency=protocol.oaics_total(state)
   # Fallback LLC publishable key when provider omits it (still HOrSw / openai_llc).
   if not pk.startswith("pk_"):
    pk="pk_live_EXAMPLE_LLC_REPLACE_ME"
    emit("Checkout response missing pk; using known openai_llc publishable key","warn","validate")
   is_cs=session_id.startswith("cs_") or str(state.get("checkout_kind") or "").startswith("stripe_cs")
   stripe=protocol.build_stripe_http(proxy,str(a.get("user_agent") or UA))
   billing_country=str(
    (state.get("checkout_state") or {}).get("country")
    or state.get("billing_country")
    or ""
   ).upper()
   if len(billing_country)!=2:
    billing_country=protocol.currency_to_country(currency)
   billing=resolve_billing(a,billing_country)
   try:
    tax_state=protocol.submit_checkout_taxes(http,a,processor,session_id,did,billing,currency)
    if tax_state:state={**state,**tax_state};pk=str(state.get("publishable_key") or pk);amount,currency=protocol.oaics_total(state)
   except Exception as tax_exc:
    emit(f"Checkout taxes soft-failed: {type(tax_exc).__name__}: {tax_exc}","warn","validate")
   try:protocol.snapshot_billing(http,a,processor,session_id,did,billing)
   except Exception as snap_exc:
    emit(f"Checkout snapshot soft-failed: {type(snap_exc).__name__}: {snap_exc}","warn","validate")

   # ---- cs_live custom Checkout (HAR): payment_pages confirm with pm_ ----
   if is_cs:
    emit(f"cs_live path: payment_pages init for {session_id[:22]}…",phase="validate")
    page=protocol.init_payment_page(stripe,session_id,pk,user_agent=str(a.get("user_agent") or UA))
    # Soft-skip PM billing update — HAR never does it; Stripe often returns 403.
    protocol.update_saved_payment_method_billing(
     stripe,pk,selected_method,billing,{"customer_session_api_key":""},str(a.get("user_agent") or UA),soft_fail=True
    )
    if not page.get("init_checksum") or not page.get("version"):
     # Some responses nest checksum later; try one GET of payment_pages via re-init fields only.
     emit(
      f"payment_pages init partial: checksum={bool(page.get('init_checksum'))} version={bool(page.get('version'))}",
      "warn",
      "validate",
     )
    emit(
     f"cs_live prepared: amount={amount} currency={currency} pm=...{selected_method[-6:]} "
     f"checksum={bool(page.get('init_checksum'))} version={page.get('version') or '-'}",
     phase="prepared",
    )
    pp={
     "short_url":a.get("short_url"),"processor_entity":processor,"checkout_session_id":session_id,
     "access_token":a.get("access_token"),"session_token":a.get("session_token"),"chatgpt_account_id":a.get("chatgpt_account_id"),
     "session_cookies":a.get("session_cookies") or {},"user_agent":a.get("user_agent") or UA,
     "checkout_device_id":a.get("checkout_device_id"),"checkout_chatgpt_session_id":a.get("checkout_chatgpt_session_id"),
     "email":a.get("email"),"proxy":candidate,"proxies":[candidate],
     "saved_payment_method_id":selected_method,
     "cs_live_payment_page":True,
     "payment_page":page,
     "prepared_checkout_state":state,
     "prepared_amount":amount,"prepared_currency":currency,
     "publishable_key":pk,
     "preserve_checkout_identity":True,
     "card_retry_count":0,"card_retry_delay":1,
    }
    return {
     "status":"prepared",
     "prepared":{"protocol_payload":pp},
     "safe":{
      "amount":amount,"currency":str(currency or "").upper(),
      "saved_payment_method_count":len(methods),"selected_payment_method":True,
      "route_attempt":index,"mode":"cs_live_payment_page",
     },
    }

   # ---- legacy oaics ConfirmationToken path ----
   ctx=protocol.fetch_deferred_elements(stripe,state,session_id,str(a.get("user_agent") or UA))
   checkout_methods=list(ctx.get("customer_payment_method_ids") or [])
   if selected_method not in checkout_methods:
    if checkout_methods:
     raise RuntimeError(
      "SAVED_PAYMENT_METHOD_CONTEXT_MISMATCH: selected card is not attached to this Checkout customer "
      f"(pm={selected_method[-8:]} account_pms={len(methods)} checkout_pms={len(checkout_methods)} "
      f"kind={state.get('checkout_kind')} entity={processor} sid={session_id[:18]})"
     )
    emit(
     f"Elements customer PM list empty (kind={state.get('checkout_kind')}); "
     f"trusting account payment_methods for pm=...{selected_method[-6:]}",
     "warn","validate",
    )
   protocol.update_saved_payment_method_billing(
    stripe,pk,selected_method,billing,ctx,str(a.get("user_agent") or UA),soft_fail=True
   )
   ctx=protocol.fetch_deferred_elements(stripe,state,session_id,str(a.get("user_agent") or UA))
   checkout_methods_after=list(ctx.get("customer_payment_method_ids") or [])
   if checkout_methods_after and selected_method not in checkout_methods_after:
    raise RuntimeError(
     "SAVED_PAYMENT_METHOD_CONTEXT_CHANGED: selected card disappeared after billing refresh "
     f"(pm={selected_method[-8:]} checkout_pms={len(checkout_methods_after)})"
    )
   emit(
    f"Checkout customer/card context matched: customer={str(ctx.get('customer_id') or '')[-6:] or 'n/a'} "
    f"pm={selected_method[-6:]} checkout_pms={len(checkout_methods_after)}",
    phase="validate",
   )
   ctoken=protocol.create_confirmation_token(stripe,pk,selected_method,str(state.get("confirm_return_url") or ""),setup_only=(amount==0),elements_context=ctx,user_agent=str(a.get("user_agent") or UA))
   emit("Saved PaymentMethod, taxes, billing and ConfirmationToken are prepared",phase="prepared")
   pp={"short_url":a.get("short_url"),"processor_entity":processor,"checkout_session_id":session_id,"access_token":a.get("access_token"),"chatgpt_account_id":a.get("chatgpt_account_id"),"session_cookies":a.get("session_cookies") or {},"user_agent":a.get("user_agent") or UA,"checkout_device_id":a.get("checkout_device_id"),"checkout_chatgpt_session_id":a.get("checkout_chatgpt_session_id"),"email":a.get("email"),"proxy":candidate,"proxies":[candidate],"saved_payment_method_id":selected_method,"confirmation_token":ctoken,"card_retry_count":0,"card_retry_delay":1,"prepared_checkout_state":state,"prepared_elements_context":ctx,"prepared_amount":amount,"prepared_currency":currency,"preserve_checkout_identity":True}
   return {"status":"prepared","prepared":{"protocol_payload":pp},"safe":{"amount":amount,"currency":currency.upper(),"saved_payment_method_count":len(methods),"selected_payment_method":True,"route_attempt":index,"mode":"oaics_ctoken"}}
  except Exception as exc:last=f"{type(exc).__name__}: {exc}";emit(f"Preparation route {index} failed: {last}","warn","validate")
 raise RuntimeError(last or "PREPARE_FAILED")

def _pi_client_secret(value)->str:
 """Deep-search a PaymentIntent client_secret so Stripe.js can run handleNextAction."""
 stack=[value];seen=set()
 while stack:
  node=stack.pop()
  if isinstance(node,dict):
   if id(node) in seen:continue
   seen.add(id(node))
   for item in node.values():
    if isinstance(item,str) and item.startswith("pi_") and "_secret_" in item:return item
    if isinstance(item,(dict,list)):stack.append(item)
  elif isinstance(node,list):
   if id(node) in seen:continue
   seen.add(id(node))
   stack.extend(node[:20])
 return ""


def _presolve_enabled()->bool:
 """付费 cs_live 必过 hCaptcha：默认在提交前就把码打好（与浏览器一致，
 省掉一次注定 unpaid 的 confirm）。SHOP_CAPTCHA_PRESOLVE=0 可关。"""
 return str(os.environ.get("SHOP_CAPTCHA_PRESOLVE") or "1").strip().lower() not in {"0","false","no","off"}


def _redact_secrets(text:str)->str:
 text=re.sub(r"(_secret_)[A-Za-z0-9]+",r"\1***",str(text))
 return re.sub(r"\b(?:pk|sk|cs|pi|seti|cuss)_[A-Za-z0-9_]+",lambda m:m.group(0)[:8]+"***",text)


def _confirm_diag(result:Any)->str:
 """confirm 响应的关键字段（脱敏）：判断是缺 captcha 还是别的门槛。"""
 if not isinstance(result,dict):
  return f"raw={type(result).__name__}"
 parts=[f"keys={','.join(sorted(str(k) for k in result.keys())[:16])}"]
 for key in ("error","last_payment_error","failure_reason","requires_action","next_action",
             "status","payment_status","payment_method_status","setup_intent","payment_intent",
             "submission_attempt","next_action","amount","currency"):
  value=result.get(key)
  if value not in (None,"",{},[]):
   parts.append(f"{key}={_redact_secrets(str(value))[:200]}")
 return " ".join(parts)


def confirm_cs_live(pp:dict[str,Any])->dict[str,Any]:
 """Confirm via Stripe payment_pages + ChatGPT approve.

 付费 cs_live 需要 Stripe 隐形 hCaptcha：优先用服务端打码（CAPSOLVER_API_KEY/2CAPTCHA_API_KEY），
 没配置就返回 status=captcha_required，由前端弹验证框让操作员解，再把 token 传回来继续。"""
 session_id=str(pp.get("checkout_session_id") or "")
 processor=str(pp.get("processor_entity") or "openai_llc")
 pm=str(pp.get("saved_payment_method_id") or "")
 pk=str(pp.get("publishable_key") or "")
 page=dict(pp.get("payment_page") or {})
 amount=int(pp.get("prepared_amount") or 0)
 currency=str(pp.get("prepared_currency") or "usd")
 if not session_id.startswith("cs_") or not pm.startswith("pm_") or not pk.startswith("pk_"):
  raise ValueError("CS_LIVE_PREPARED_CONTEXT_INVALID")
 proxy=protocol.normalize_proxy(str(pp.get("proxy") or ""))
 ua=str(pp.get("user_agent") or UA)
 did=str(pp.get("checkout_device_id") or uuid.uuid4())
 http=protocol.build_identity_http(proxy,ua)
 stripe=protocol.build_stripe_http(proxy,ua)
 protocol.install_cookies(http,dict(pp.get("session_cookies") or {}),did)
 # Refresh init if checksum/version missing.
 if not page.get("init_checksum") or not page.get("version"):
  emit("Refreshing payment_pages init before confirm",phase="protocol")
  page=protocol.init_payment_page(stripe,session_id,pk,user_agent=ua,stripe_js_id=str(page.get("stripe_js_id") or ""))
 # HAR entry 138：浏览器会用 POST /v1/payment_pages/{cs} 把税区设成免税州地址
 # （tax_region[...]）。只在这里（cs_live 分支）做，oaics 不动。
 try:
  _billing=pp.get("billing_details") if isinstance(pp.get("billing_details"),dict) else {}
  if not _billing:
   _billing={"address":{"country":"US","line1":"15863 Bristlecone","city":"La Pine","state":"OR","postal_code":"97739"}}
  _tax_resp=protocol.set_tax_region(
   stripe,session_id,pk,_billing,user_agent=ua,
   elements_session_id=str(page.get("elements_session_id") or ""),
   stripe_js_id=str(page.get("stripe_js_id") or ""),
  )
  emit("payment_pages tax_region set (US/Oregon)",phase="protocol")
  # 设完免税税区后会话金额会变（例如按账号税籍加的那 5% 会被去掉）→ 必须用新金额 confirm，
  # 否则上游报 checkout_upcoming_invoice_mismatch（发票金额与 confirm 的对不上）。
  _due=0
  try:
   _due=int(((_tax_resp.get("total_summary") or {}).get("due")) or 0)
  except Exception:
   _due=0
  if _due and _due!=amount:
   emit(f"tax_region adjusted amount: {amount} -> {_due} {currency}",phase="protocol")
   amount=_due
  elif not _due:
   emit("tax_region response has no total_summary.due; keep original amount","warn","protocol")
 except Exception as exc:
  emit(f"payment_pages tax_region skipped: {type(exc).__name__}: {exc}","warn","protocol")
 emit(
  f"cs_live payment_pages confirm pm=...{pm[-6:]} amount={amount} checksum={bool(page.get('init_checksum'))}",
  phase="protocol",
 )
 captcha_token=str(pp.get("passive_captcha_token") or "").strip()
 captcha_ekey=str(pp.get("passive_captcha_ekey") or "").strip()
 # 先打码再提交：付费 cs_live 的 confirm 必须带 Stripe 隐形 hCaptcha 的
 # passive_captcha_token（浏览器 HAR 证实），不带 token 的 confirm 注定 unpaid/open。
 presolved=False
 if not captcha_token and _presolve_enabled():
  try:
   _solved_in=time.time()
   _sitekey=str(page.get("site_key") or "").strip() or protocol.STRIPE_HCAPTCHA_SITEKEYS[0]
   if _sitekey != protocol.STRIPE_HCAPTCHA_SITEKEYS[0]:
    emit(f"SITEKEY_MISMATCH: 会话 site_key={_sitekey}，硬编码={protocol.STRIPE_HCAPTCHA_SITEKEYS[0]}（用会话的）","warn","protocol")
   _solved=protocol.solve_hcaptcha_token_full(
    sitekey=_sitekey,
    user_agent=ua,
   )
   captcha_token=str((_solved or {}).get("token") or "").strip()
   if captcha_token:
    ua=str((_solved or {}).get("user_agent") or ua)
    presolved=True
    emit(f"cs_live hCaptcha pre-solved in {time.time()-_solved_in:.1f}s (len={len(captcha_token)}); confirm carries the token",phase="protocol")
   else:
    emit("cs_live hCaptcha pre-solve returned an empty token","warn","protocol")
  except Exception as exc:
   emit(f"cs_live hCaptcha pre-solve failed: {type(exc).__name__}: {exc}","warn","protocol")

 def _confirm(token:str,ua_override:str="")->dict[str,Any]:
  return protocol.confirm_payment_page(
   stripe,session_id,pk,pm,
   expected_amount=amount,
   init_checksum=str(page.get("init_checksum") or ""),
   version=str(page.get("version") or ""),
   elements_session_id=str(page.get("elements_session_id") or ""),
   elements_session_config_id=str(page.get("elements_session_config_id") or ""),
   checkout_config_id=str(page.get("checkout_config_id") or ""),
   stripe_js_id=str(page.get("stripe_js_id") or ""),
   user_agent=str(ua_override or ua),
   passive_captcha_token=token,
   passive_captcha_ekey=captcha_ekey,
  )

 token_submitted=bool(captcha_token)   # token 一次性：带着它 confirm 过就算已消耗
 confirm_result=_confirm(captcha_token)
 action=protocol.next_action_payload(confirm_result if isinstance(confirm_result,dict) else {})
 if action:
  emit(
   f"cs_live PaymentIntent needs browser verification: type={action.get('type') or '-'}",
   "warn","protocol",
  )
  return {
   "status":"verification_required",
   "checkout_session_id":session_id,
   "processor_entity":processor,
   "stripe_publishable_key":pk,
   "intent_type":"payment_intent",
   "intent_client_secret":_pi_client_secret(confirm_result) or _pi_client_secret(page),
   "next_action":action,
   "checkout_amount":amount,
   "checkout_currency":currency.upper(),
   "flow":"cs_live_payment_page",
   "needs_approval":True,
   "subscription":{"verified":False,"plan":"","verification_state":"verification_required"},
   "account_email":str(pp.get("email") or ""),
   "checkout_url":str(pp.get("short_url") or ""),
  }
 confirm_pay,confirm_sess=protocol.payment_status_from_page(confirm_result if isinstance(confirm_result,dict) else {})
 challenge=protocol.extract_setup_intent_challenge(confirm_result if isinstance(confirm_result,dict) else {})
 paid_now=confirm_pay in {"paid","complete","succeeded"}
 if paid_now and captcha_token:
  emit(f"cs_live confirm PAID with {'pre-solved' if presolved else 'supplied'} hCaptcha token",phase="protocol")

 def _approve_and_read(tag):
  """HAR 顺序：approve → GET /v1/payment_pages/{cs}，读权威状态 / PI 挑战 / 拒付原因。"""
  try:
   _ap=protocol.approve_oaics_checkout(http,pp,processor,session_id,did,did,proxy)
   _dump=""
   try:
    _dump=protocol._dump_debug('approve',session_id,{'checkout_session_id':session_id},_ap)
   except Exception:
    pass
   emit(f"{tag} approve result: {_confirm_diag(_ap)} dump={_dump}",phase="protocol")
  except Exception as exc:
   emit(f"{tag} approve failed: {type(exc).__name__}: {exc}","warn","protocol")
  state={}
  try:
   state=protocol.get_payment_page(
    stripe,session_id,pk,user_agent=ua,
    elements_session_id=str(page.get("elements_session_id") or ""),
    stripe_js_id=str(page.get("stripe_js_id") or ""),
   )
  except Exception as exc:
   emit(f"{tag} payment_pages GET failed: {type(exc).__name__}: {exc}","warn","protocol")
  _paid=False
  _decline={}
  _pi={}
  if isinstance(state,dict) and state:
   _paid=str(state.get("payment_status") or "").lower() in {"paid","complete","succeeded"}
   _decline=protocol.payment_failure_from_page(state)
   _pi=protocol.pi_challenge_from_page(state)
  if _paid:
   emit(f"{tag} payment_status=paid",phase="protocol")
  elif _decline:
   emit(f"{tag} payment refused: {_decline.get('code')}/{_decline.get('decline_code')} {_decline.get('message')}","warn","protocol")
  elif _pi:
   emit(f"{tag} PI needs hCaptcha: site_key={_pi.get('site_key')} pi={str(_pi.get('payment_intent_id'))[:16]}","warn","protocol")
  else:
   emit(f"{tag} still not paid: {_confirm_diag(state)}","warn","protocol")
  return _paid,_decline,_pi

 def _common(extra):
  payload={
   "flow":"cs_live_payment_page",
   "checkout_session_id":session_id,
   "processor_entity":processor,
   "stripe_publishable_key":pk,
   "checkout_amount":amount,
   "checkout_currency":currency.upper(),
   "account_email":str(pp.get("email") or ""),
   "checkout_url":str(pp.get("short_url") or ""),
  }
  payload.update(extra)
  return payload

 def _fail_payload(decline):
  return _common({
   "status":"payment_failed",
   "decline":dict(decline or {}),
   "subscription":{"verified":False,"plan":"","verification_state":"payment_failed"},
  })

 def _pi_payload(pi):
  return _common({
   "status":"pi_captcha_required",
   "pi_challenge":dict(pi or {}),
   "subscription":{"verified":False,"plan":"","verification_state":"pi_captcha_required"},
  })

 paid_now,decline,pi_gate=_approve_and_read("confirm")
 if decline and not paid_now:
  return _fail_payload(decline)
 if pi_gate and not paid_now:
  return _pi_payload(pi_gate)

 # 到这里既没 PAID、也没拒付、也没有 PI 验证要求 → 视为"被动人机验证没过"，
 # 补一个新的被动码重走一轮 confirm → approve → GET（token 单次有效，必须换新的）。
 if not paid_now and (captcha_token or challenge.get("needs_challenge") or challenge.get("client_secret") or confirm_pay in {"unpaid",""}):
  # 关掉服务端打码（SHOP_CAPTCHA_PRESOLVE=0）时，这里只等前端交回的 token，不再抢着解
  if _presolve_enabled() and (not captcha_token or token_submitted):
   solved_ua=""
   try:
    _sitekey2=str(page.get("site_key") or "").strip() or protocol.STRIPE_HCAPTCHA_SITEKEYS[0]
    if _sitekey2 != protocol.STRIPE_HCAPTCHA_SITEKEYS[0]:
     emit(f"SITEKEY_MISMATCH: 会话 site_key={_sitekey2}（重试也用会话的）","warn","protocol")
    solved=protocol.solve_hcaptcha_token_full(
     sitekey=_sitekey2,
     pageurl=protocol.STRIPE_HCAPTCHA_PAGEURL,
     user_agent=ua,
    )
    token_value=str((solved or {}).get("token") or "")
    solved_ua=str((solved or {}).get("user_agent") or "")
    if token_value:
     captcha_token=token_value
     token_submitted=False
     emit(
      f"Server-side hCaptcha solved (len={len(token_value)}，ua={'platform' if solved_ua and solved_ua!=ua else 'original'}); retrying confirm",
      "info","protocol",
     )
   except Exception as exc:
    emit(f"Server-side hCaptcha unavailable ({type(exc).__name__}: {exc}); will ask the operator in the browser","warn","protocol")
  if captcha_token:
   try:
    if challenge.get("client_secret"):
     try:
      protocol.verify_setup_intent_challenge(
       stripe,pk,str(challenge.get("client_secret") or ""),captcha_token,
       challenge_response_ekey=captcha_ekey,user_agent=ua,
      )
      emit("setup_intent verify_challenge OK","info","protocol")
     except Exception as exc:
      emit(f"verify_challenge soft-failed: {type(exc).__name__}: {exc}","warn","protocol")
    try:
     page=protocol.init_payment_page(stripe,session_id,pk,user_agent=ua,stripe_js_id=str(page.get("stripe_js_id") or ""))
    except Exception as exc:
     emit(f"payment_pages re-init soft-failed: {type(exc).__name__}: {exc}","warn","protocol")
    confirm_result=_confirm(captcha_token,ua_override=solved_ua)
    confirm_pay,confirm_sess=protocol.payment_status_from_page(confirm_result if isinstance(confirm_result,dict) else {})
    challenge=protocol.extract_setup_intent_challenge(confirm_result if isinstance(confirm_result,dict) else {})
    paid_now=confirm_pay in {"paid","complete","succeeded"}
   except Exception as exc:
    emit(f"confirm with captcha token failed: {type(exc).__name__}: {exc}","warn","protocol")
   paid_now,decline,pi_gate=_approve_and_read("captcha-retry")
   if decline and not paid_now:
    return _fail_payload(decline)
   if pi_gate and not paid_now:
    return _pi_payload(pi_gate)

 if not paid_now:
  emit(
   f"cs_live needs machine verification: confirm={confirm_pay or '/'}/{confirm_sess or '-'} "
   f"challenge={challenge.get('needs_challenge') or '-'} token_len={len(captcha_token)} "
   f"ekey={'yes' if captcha_ekey else 'no'} pre_solved={presolved} {_confirm_diag(confirm_result)}",
   "warn","protocol",
  )
  return {
   "status":"captcha_required",
   "flow":"cs_live_payment_page",
   "checkout_session_id":session_id,
   "processor_entity":processor,
   "stripe_publishable_key":pk,
   "checkout_amount":amount,
   "checkout_currency":currency.upper(),
   "account_email":str(pp.get("email") or ""),
   "checkout_url":str(pp.get("short_url") or ""),
   "captcha":{
    "vendor":"hcaptcha",
    "sitekey":str(protocol.STRIPE_HCAPTCHA_SITEKEYS[0]),
    "pageurl":str(protocol.STRIPE_HCAPTCHA_PAGEURL),
    "setup_intent_client_secret":str(challenge.get("client_secret") or ""),
    "attempt":int(pp.get("captcha_attempts") or 0)+1,
    "token_submitted":bool(captcha_token),
   },
   "subscription":{"verified":False,"plan":"","verification_state":"captcha_required"},
  }
 payment_status="paid" if paid_now else (confirm_pay or "unpaid")
 emit(f"post-approve payment_status={payment_status or '-'}",phase="protocol")
 subscription=protocol.verify_subscription_state(http,pp,processor,session_id,did)
 paid=payment_status in {"paid","complete","succeeded"}
 # Hard guard against false Plus: unpaid/open checkout must never report success/到账.
 if subscription.get("verified") and not paid:
  emit(
   f"Rejecting Plus success without paid session (payment_status={payment_status or '-'} confirm={confirm_pay or '/'}/{confirm_sess or '-'})",
   "warn",
   "protocol",
  )
  subscription=dict(subscription)
  subscription.update(
   verified=False,
   verification_state="unknown",
   error="PLUS_WITHOUT_PAID_CHECKOUT",
  )
 if subscription.get("verified") and paid:
  status="success"
 else:
  status="pending_verification"
 return {
  "status":status,
  "checkout_session_id":session_id,
  "processor_entity":processor,
  "checkout_amount":amount,
  "checkout_currency":currency.upper(),
  "intent_type":"payment_page",
  "intent_status":payment_status or str((confirm_result or {}).get("status") or ""),
  "subscription":subscription,
  "flow":"cs_live_payment_page",
  "payment_page_confirm":{k:confirm_result.get(k) for k in ("id","object","status","payment_status") if isinstance(confirm_result,dict) and k in confirm_result},
 }

def recheck_cs_live(pp:dict[str,Any])->dict[str,Any]:
 """浏览器用 Stripe.js 完成 PI 验证后：只回读状态，落定 paid / 拒付 / 仍需验证。"""
 session_id=str(pp.get("checkout_session_id") or "")
 processor=str(pp.get("processor_entity") or "openai_llc")
 pk=str(pp.get("publishable_key") or "")
 if not session_id.startswith("cs_"):
  raise ValueError("CS_LIVE_PREPARED_CONTEXT_INVALID")
 proxy=protocol.normalize_proxy(str(pp.get("proxy") or ""))
 ua=str(pp.get("user_agent") or UA)
 did=str(pp.get("checkout_device_id") or uuid.uuid4())
 stripe=protocol.build_stripe_http(proxy,ua)
 challenge=dict(pp.get("pi_challenge") or {})
 # 轮询回读：浏览器解完验证后会话字段可能有几秒延迟，且 PI 已 succeeded 就是付款成功。
 state={}
 paid=False
 decline={}
 for _attempt in range(1,9):
  state={}
  try:
   state=protocol.get_payment_page(
    stripe,session_id,pk,user_agent=ua,
    elements_session_id=str(pp.get("elements_session_id") or ""),
    stripe_js_id=str(pp.get("stripe_js_id") or ""),
   )
  except Exception as exc:
   emit(f"recheck GET failed ({_attempt}/8): {type(exc).__name__}: {exc}","warn","protocol")
  _pi=state.get("payment_intent") if isinstance(state.get("payment_intent"),dict) else {}
  _pi_status=str(_pi.get("status") or "").lower()
  paid=bool(state) and (str(state.get("payment_status") or "").lower() in {"paid","complete","succeeded"} or _pi_status=="succeeded")
  decline=protocol.payment_failure_from_page(state) if state else {}
  emit(f"recheck {_attempt}/8: session={state.get('payment_status') if state else '-'} pi={_pi_status or '-'} decline={decline.get('code') or '-'}",phase="protocol")
  if paid or decline:
   break
  time.sleep(4)
 if paid:
  # 付款成功后上游会吊销旧 accessToken（token_invalidated），且订阅生效有几秒到几十秒延迟：
  # 先尝试用 sessionToken 刷新，再轮询读订阅，直到读到 verified 或目标档。
  sub={}
  _token=str(pp.get("access_token") or "")
  _session_token=str(pp.get("session_token") or "")
  _target=str(pp.get("target_plan_name") or "")
  try:
   _attempts=int(os.environ.get("SHOP_VERIFY_ATTEMPTS") or 15)
  except Exception:
   _attempts=15
  try:
   _delay=float(os.environ.get("SHOP_VERIFY_DELAY_SECONDS") or 2)
  except Exception:
   _delay=2.0
  _msg_prev=""
  _token_ok=bool(_token)
  for _i in range(1,max(1,_attempts)+1):
   try:
    _http=protocol.build_identity_http(proxy,ua)
    protocol.install_cookies(_http,dict(pp.get("session_cookies") or {}),did)
    _pp=dict(pp); _pp["access_token"]=_token
    sub=protocol.verify_subscription_state(_http,_pp,processor,session_id,did) or {}
   except Exception as exc:
    emit(f"recheck subscription verify failed ({_i}/{_attempts}): {type(exc).__name__}: {exc}","warn","protocol")
    sub={}
   _msg_prev=str(sub.get("error") or "") if isinstance(sub, dict) else ""
   if "401" in _msg_prev:
    _token_ok=False
   if _token_ok:
    _msg_prev=""
   _plan=str((sub or {}).get("plan") or (sub or {}).get("plan_type") or "")
   emit(f"recheck subscription {_i}/{_attempts}: plan={_plan or '-'} verified={bool((sub or {}).get('verified'))}","info","protocol")
   if (sub or {}).get("verified") or (_target and _plan==_target):
    break
   if _session_token and (_i==1 or "401" in str(_msg_prev or "") or not _token_ok):
    try:
     import shop_front as _sf
     _fresh=_sf.refresh_access_token(_session_token,did,proxy)
     if _fresh:
      _token=_fresh
      emit("recheck refreshed access token (old one invalidated)","info","protocol")
    except Exception as exc:
     emit(f"recheck refresh token failed: {type(exc).__name__}: {exc}","warn","protocol")
   time.sleep(_delay)
  return {"status":"success","flow":"cs_live_payment_page","checkout_session_id":session_id,
          "processor_entity":processor,"stripe_publishable_key":pk,
          "checkout_amount":int(pp.get("prepared_amount") or 0),
          "checkout_currency":str(pp.get("prepared_currency") or "usd").upper(),
          "account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or ""),
          "subscription":{"verified":bool(sub.get("verified")),
                          "plan":str(sub.get("plan") or sub.get("plan_type") or ""),
                          "verification_state":"paid"}}
 pi_next=protocol.pi_challenge_from_page(state) if state else {}
 if decline and not pi_next:
  return {"status":"payment_failed","flow":"cs_live_payment_page","checkout_session_id":session_id,
          "processor_entity":processor,"stripe_publishable_key":pk,"decline":decline,
          "account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or ""),
          "subscription":{"verified":False,"plan":"","verification_state":"payment_failed"}}
 return {"status":"pi_captcha_required","flow":"cs_live_payment_page","checkout_session_id":session_id,
         "processor_entity":processor,"stripe_publishable_key":pk,
         "pi_challenge":pi_next or challenge,"captcha_retry":True,
         "account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or ""),
         "subscription":{"verified":False,"plan":"","verification_state":"pi_captcha_required"}}


def verify_cs_live_challenge(pp:dict[str,Any],token:str,ekey:str="")->dict[str,Any]:
 """前端解完 PI 级 hCaptcha 后继续：verify_challenge → 再读状态 → paid / 拒付 / 还要验证。

 HAR entry 262：POST /v1/payment_intents/{pi}/verify_challenge
   challenge_response_token / challenge_response_ekey / client_secret / captcha_vendor_name=hcaptcha
 """
 session_id=str(pp.get("checkout_session_id") or "")
 processor=str(pp.get("processor_entity") or "openai_llc")
 pk=str(pp.get("publishable_key") or "")
 if not session_id.startswith("cs_"):
  raise ValueError("CS_LIVE_PREPARED_CONTEXT_INVALID")
 challenge=dict(pp.get("pi_challenge") or {})
 proxy=protocol.normalize_proxy(str(pp.get("proxy") or ""))
 ua=str(pp.get("user_agent") or UA)
 stripe=protocol.build_stripe_http(proxy,ua)
 url=str(challenge.get("verification_url") or "")
 result={}
 emit(f"verify_challenge submit: token_len={len(str(token or ''))} ekey_len={len(str(ekey or ''))}","info","protocol")
 try:
  result=protocol.verify_pi_challenge(
   stripe,url,
   client_secret=str(challenge.get("client_secret") or ""),
   token=str(token or ""),ekey=str(ekey or ""),pk=pk,user_agent=ua,
  )
  emit(f"verify_challenge result: {_confirm_diag(result)}",phase="protocol")
 except Exception as exc:
  emit(f"verify_challenge failed: {type(exc).__name__}: {exc}","warn","protocol")
 state={}
 try:
  state=protocol.get_payment_page(
   stripe,session_id,pk,user_agent=ua,
   elements_session_id=str(pp.get("elements_session_id") or ""),
   stripe_js_id=str(pp.get("stripe_js_id") or ""),
  )
 except Exception as exc:
  emit(f"post-challenge GET failed: {type(exc).__name__}: {exc}","warn","protocol")
 paid=str(state.get("payment_status") or "").lower() in {"paid","complete","succeeded"} if state else False
 decline=protocol.payment_failure_from_page(state) if state else {}
 if not paid and not decline:
  pi_err=result.get("last_payment_error") if isinstance(result.get("last_payment_error"),dict) else {}
  if pi_err:
   decline={"code":str(pi_err.get("code") or ""),"decline_code":str(pi_err.get("decline_code") or ""),
            "message":str(pi_err.get("message") or "人机验证未通过"),"payment_intent_id":""}
 if paid:
  sub={}
  try:
   http=protocol.build_identity_http(proxy,ua)
   protocol.install_cookies(http,dict(pp.get("session_cookies") or {}),str(pp.get("checkout_device_id") or ""))
   sub=protocol.verify_subscription_state(http,pp,processor,session_id,str(pp.get("checkout_device_id") or "")) or {}
  except Exception as exc:
   emit(f"post-challenge subscription verify failed: {type(exc).__name__}: {exc}","warn","protocol")
  return {"status":"success","flow":"cs_live_payment_page","checkout_session_id":session_id,
          "processor_entity":processor,"stripe_publishable_key":pk,"checkout_amount":int(pp.get("prepared_amount") or 0),
          "checkout_currency":str(pp.get("prepared_currency") or "usd").upper(),
          "account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or ""),
          "subscription":{"verified":bool(sub.get("verified")),"plan":str(sub.get("plan") or sub.get("plan_type") or ""),
                          "verification_state":"paid"}}
 if decline:
  _code=str(decline.get("code") or "")
  _attempt=int(pp.get("captcha_attempts") or 0)+1
  # 人机验证未通过（captcha challenge failed）是可重试的：PI 还在等验证，让用户再解一次
  if _code=="payment_intent_authentication_failure" and _attempt<=4:
   emit(f"captcha challenge failed, ask user to solve again (attempt {_attempt}/4)","warn","protocol")
   _next=protocol.pi_challenge_from_page(state) or challenge
   _next=dict(_next)
   _next["attempt"]=_attempt
   return {"status":"pi_captcha_required","flow":"cs_live_payment_page","checkout_session_id":session_id,
           "processor_entity":processor,"stripe_publishable_key":pk,"pi_challenge":_next,
           "captcha_retry":True,"attempt":_attempt,
           "account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or ""),
           "subscription":{"verified":False,"plan":"","verification_state":"pi_captcha_required"}}
  return {"status":"payment_failed","flow":"cs_live_payment_page","checkout_session_id":session_id,
          "processor_entity":processor,"stripe_publishable_key":pk,"decline":decline,
          "account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or ""),
          "subscription":{"verified":False,"plan":"","verification_state":"payment_failed"}}
 return {"status":"pi_captcha_required","flow":"cs_live_payment_page","checkout_session_id":session_id,
         "processor_entity":processor,"stripe_publishable_key":pk,
         "pi_challenge":protocol.pi_challenge_from_page(state) or challenge,
         "account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or ""),
         "subscription":{"verified":False,"plan":"","verification_state":"pi_captcha_required"}}


def confirm(prepared:dict[str,Any])->dict[str,Any]:
 pp=dict(prepared.get("protocol_payload") or {})
 if not pp:raise ValueError("PREPARED_CONTEXT_INVALID")
 # Modern cs_live path (HAR): payment_pages + approve, no ConfirmationToken.
 if pp.get("cs_live_payment_page") or str(pp.get("checkout_session_id") or "").startswith("cs_"):
  if not str(pp.get("saved_payment_method_id") or "").startswith("pm_"):
   raise ValueError("PREPARED_CONTEXT_INVALID")
  emit("Barrier released; cs_live payment_pages submit",phase="protocol")
  result=dict(confirm_cs_live(pp) or {})
  result.update({"account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or "")})
  return result
 if not str(pp.get("confirmation_token") or "").startswith("ctoken_"):
  raise ValueError("PREPARED_CONTEXT_INVALID")
 emit("Barrier released; submitting subscription now",phase="protocol");result=dict(protocol.run(pp) or {});result.update({"flow":"batch_saved_card_protocol","account_email":str(pp.get("email") or ""),"checkout_url":str(pp.get("short_url") or "")});return result
def main()->int:
 if RUNTIME_MISSING:raise RuntimeError("PROTOCOL_RUNTIME_DEPENDENCY_MISSING: "+", ".join(RUNTIME_MISSING))
 payload=json.loads(sys.stdin.read() or "{}");mode=str(payload.get("mode") or "run").lower()
 if mode=="prepare":result=prepare(dict(payload.get("snapshot") or {}),list(payload.get("proxies") or []))
 elif mode=="confirm":result=confirm(dict(payload.get("prepared") or {}))
 else:
  pre=prepare(dict(payload.get("snapshot") or {}),list(payload.get("proxies") or []));result=confirm(dict(pre.get("prepared") or {}))
 print(json.dumps({"type":"result","result":result},ensure_ascii=True),flush=True);return 0
if __name__=="__main__":
 try:raise SystemExit(main())
 except Exception as exc:print(json.dumps({"type":"error","error":f"{type(exc).__name__}: {exc}"},ensure_ascii=True),flush=True);raise SystemExit(1)
