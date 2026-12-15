# 前端交接说明（给改 UI 的 AI/同学）

本包是 your-server.example.com 上正在运行的 shop 项目（`protocol-card-binding`）源码快照，已应用 `shop-hardening-20260927` 加固。
你要改的是**页面部分**，后端逻辑请尽量别动（见第 3 节红线）。

## 1. 页面文件

| 文件 | 作用 | 备注 |
| --- | --- | --- |
| `shop.html` | 开通新套餐（7 步流程 + 3DS 面板 + 进度轮询） | 客户主入口，登录后可见 |
| `upgrade.html` | Plus → Pro 5x 升级补差价 | 含绑卡、选卡、扣款记录 |
| `login.html` | 登录 / 注册 | 公开页 |
| `console.html` | 客户控制台：余额、卡密兑换、充值记录、积分流水 | 分页 + 累计口径 |
| `admin.html` | 管理员：用户、全部流水、卡密、**人工核验**支付 | 需管理员密码 |
| `templates/*.html` + `static/*.js/css` | 内部卡台/批量协议工具 | 只在挂载点内可达，一般不用管 |
| `tests/test_shop_ui_security.js` | 页面级安全测试（转义 / 跳转校验 / 分页 / 累计） | **改完必须跑过** |

后端：`app.py`（主应用）、`shop_front.py`（shop + 用户体系路由）、`shop_users.py`（积分账本）。
设计变量在 `shop.html` 的 `:root`（浅色、`--accent:#1677ff`、圆角 6px），新页面请沿用同一套 token。

## 2. 页面依赖的接口（改 UI 可以，别改字段含义）

| 接口 | 用途 |
| --- | --- |
| `POST /api/shop/user/register\|login\|logout`、`GET /api/shop/user/session` | 登录态；`session` 返回 `user.credits` 和 `credits_per_payment`(=2) |
| `POST /api/shop/user/redeem` | 卡密兑换积分，返回 `added` / `balance` |
| `GET /api/shop/user/records?limit=&offset=` | 我的记录；返回 `payments` / `ledger` / `totals` / `page`（非法分页参数返回 400） |
| `POST /api/shop/inspect\|quote\|refresh\|commit\|setup\|bind-card\|verify/continue` | 开通流程（提交类接口**不可自动重试**） |
| `POST /api/shop/upgrade/*` | 升级流程（同上） |
| `GET /api/shop/jobs/<job_id>` | 进度轮询；现在**必须登录且是本人的任务**，否则 404 |
| `POST /api/shop/admin/login\|logout`、`GET /api/shop/admin/overview`、`POST /api/shop/admin/user` | 管理端（`overview` 支持 `limit/offset/q`） |

状态枚举（前后端共用，页面里的 `STATUS` 映射要与之一致）：
`running` 执行中、`verification_required` 等待验证、`pending_verification` 待确认、**`unknown` 状态未知**、`ready` 已完成、`error` 已失败。
积分流水 `reason`：`redeem_code` 卡密兑换、`payment` 协议支付、`payment_refund` 失败退回、`admin_adjust` 管理员调整、`register_bonus` 注册赠送。

## 3. 红线（改了会出事）

1. **登录闸门**：除 `/login`、`/tutorial`、`/admin` 外所有页面要求登录；接口未登录返回 401 + `LOGIN_REQUIRED`。
   页面的 `api()` 必须在 401 时跳 `/login?next=...`，在 402（`INSUFFICIENT_CREDITS`）时提示去控制台兑换积分。
   跳转目标只允许站内相对路径（不要拼外链）。
2. **提交类接口禁止自动重试**：`/api/shop/commit`、`/api/shop/upgrade/commit`、`/api/shop/verify/continue`
   超时/断网可能"已受理"，重试会重复扣款。现有文案是"结果未知，请先核账，切勿重新提交"，不要改回"请重试"。
   `RETRY_SAFE_POSTS` 只允许 `inspect/quote/refresh`。
3. **不要在前端计算/展示"自动退款"承诺**：只有能确认未付款的失败才退分；`pending_verification` / `unknown` 不退分，
   要等管理员在 `/admin` 人工核验。页面文案与状态配色要体现这一点。
4. **不要引入外部 CDN / 不在页面里内联密钥**：整站自签 HTTPS + 无外网依赖，第三方脚本会被拦。
5. 管理页动作只能走后端接口：`action` = `create_user` / `adjust` / `status` / `password` / `note` / `create_codes` / `disable_code` / `resolve_payment`。
6. 输出到 DOM 的用户数据一律转义（`tests/test_shop_ui_security.js` 会检查）。

## 4. 自测

```bash
# 页面安全测试（改完 UI 必须过）
node tests/test_shop_ui_security.js

# 端到端（用临时数据目录，不碰线上数据）
set -a; . ./.env; set +a
SHOP_USER_DATA_DIR=/tmp/ui-check .venv/bin/python tests/test_user_system_live.py   # 期望 47 通过

# 其余后端契约测试
.venv/bin/python -m unittest discover -s tests     # 期望 96 通过 / 2 失败（见下）
```
> 已知 3 项失败，都是**测试自身与线上 env 的差异**，加固前后一致、与业务代码无关：
> 1. `test_unified_flow::test_unified_batch_confirm_accepts_200_jobs`、`test_protocol_batch_confirm_accepts_200_jobs`
>    ——断言写死了"批量 200 并发"，而线上 `.env` 把 `PH_PORTAL_MAX_BATCH_CONCURRENCY` 设成 2；本地把该变量去掉即全过。
> 2. `test_shop_payment_security::test_already_upgraded_refunds_without_payment`
>    ——桩太薄：`_upgrade_http` 返回裸 `object()`，`PAYMENT_METHODS` 步骤必然 `AttributeError`，
>    所以任务状态停在 `error`（该用例真正要断言的"已升级→不扣款且退分"是好的，积分回到 2）。改桩即可，不影响线上。

部署（服务器上）：`systemctl restart protocol-shop`；服务以专用账号 `protocolshop` 运行，代码目录属它所有。

## 5. 金额不符（第 4 步）现在会汇报原因

`POST /api/shop/quote`、`POST /api/shop/refresh` 的响应新增（前端第 4 步直接用，不要自己翻译）：

| 字段 | 含义 |
| --- | --- |
| `reason` | `OK` / `TAX_INCLUDED`（免税地址没生效，上游把 VAT 加回来了）/ `PRICE_DRIFT`（±5% 内漂移）/ `PRICE_CHANGED`（价表过期）/ `CURRENCY_MISMATCH` / `NO_AMOUNT` |
| `amount_diag` | 金额摊平：`target` 价表目标、`sticker` 建单价签、`taxes_amount` 税费接口回价、`stored_amount` 回读的 Checkout 权威价、`observed` 判定值、`attempts` 尝试次数、`delta_percent` 偏差、`tax_error`/`snapshot_error`/`reread_error` |
| `suggested_target` | 建议目标价（`PRICE_DRIFT`/`PRICE_CHANGED`/`TAX_INCLUDED` 时给出），写进 `.env` 的 `SHOP_TARGET_<REGION>_<PLAN>` |
| `target_candidates` | 候选价（当前值 / 未税值 / 价签 / 含税价签），判断"上游调价 vs 汇率漂移"时看它 |

* `amount_ok=false` 时第 4 步展示 `amount_diag.message`（后端给的中文）+ `suggested_target`，不要再退回"金额不符"四个字。
* 金额对不上时后端会自动**回读 Checkout 权威总价**（真正扣款按它走）并**重试一轮**（地址快照→税费，反序再来一遍），
  上限 `SHOP_AMOUNT_RETRY_BUDGET` 秒（默认 20）。所以第 4 步偶尔会比平时慢十几秒，属正常；
  `api()` 默认 300s 超时够用，**不要调小**。
* `stored_amount` 是回读到的权威总价：它等于目标价时会直接放行（说明真正扣款金额是对的，只是税费接口回价不准）。
