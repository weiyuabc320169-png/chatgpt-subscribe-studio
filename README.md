# chatgpt-subscribe-studio

> **基于 Flask 的 ChatGPT / OpenAI 订阅开通与绑卡引擎**
> 多地区定价 · 托管（cslive）与自定义（oaics）双 Stripe 结账协议 · 独立绑卡服务 · JSON 存储

---

## ⚠️ 免责声明（务必先读）

本项目仅供**研究与学习**使用，用于研究 Stripe Checkout 的协议形态、多地区税费/定价差异，以及自动化工程实践。

- 使用本项目可能违反 **OpenAI 使用条款**、**Stripe 服务条款**及你所在地区的法律法规（支付合规、反欺诈、消费者保护、制裁与出口管制等）。
- 作者**不提供任何担保**，不对使用本项目造成的任何损失（账户封禁、资金损失、法律风险等）负责。
- 请勿用于未经授权的支付、代付、洗钱、欺诈或任何非法目的。**不要在生产环境用真实资金测试。**
- 若你所在司法辖区或你的服务条款不允许此类自动化，请立即停止使用并删除本仓库副本。

完整声明见 [DISCLAIMER.md](./DISCLAIMER.md)。

---

## English Abstract

A Flask-based engine for ChatGPT/OpenAI subscription checkout and card binding. It supports multi-region pricing (PH/EG/CL/US), two Stripe checkout protocols (hosted `cs_live_*` and custom `oaics_*`), a standalone card-binding service (SetupIntent → PaymentMethod → `pm_`), a JSON-file user/credit/payment ledger, and an hCaptcha-aware confirm path. **For research and educational purposes only** — see DISCLAIMER.

---

## 1. 功能概览

| 能力 | 说明 |
|---|---|
| 多地区 | 菲律宾（PH/PHP，12% VAT）、埃及（EG/EGP，14%）、智利（CL/CLP，19%，零小数币种）、美国（US/USD） |
| 多套餐 | ChatGPT Plus、Pro 5x、Pro 20x（目标价按地区配置，可用环境变量覆盖） |
| 双协议 | `cslive`：Stripe 托管结账 `cs_live_*`（`payment_pages` 流程）；`oaics`：自定义结账 `oaics_*`（Elements + ConfirmationToken） |
| 免税地址 | 账单地址固定为美国俄勒冈（US/OR），用于剥离属地税；能否免掉取决于发卡行/卡属地 |
| 绑卡分离 | 独立绑卡服务：`SetupIntent → POST /v1/payment_methods → confirm → pm_`，店铺侧再用 `pm_` 提交结账 |
| 金额校验 | 目标价 + 容差校验；上游调价/含税时返回 `amount_diag`（原因、候选价、建议目标价） |
| 人机验证 | 被动 hCaptcha 预解 + PaymentIntent 级挑战（弹窗渲染，用户完成验证后继续） |
| 用户系统 | 注册/登录/积分账本/兑换码/订单历史；未核实支付会阻断同账号重复下单 |
| 反风控 | Node/V8 沙箱生成 OpenAI Sentinel / so-token；出口代理预检（国家/延迟） |
| 存储 | 单文件 JSON（用户 / 账本 / 兑换码 / 支付记录），进程内锁 + 原子写，无数据库 |

---

## 2. 架构与进程拓扑

```
                 ┌───────────────────────────────┐
 浏览器 ──TLS──▶ │ nginx  :443   (店铺站点)      │──▶ gunicorn 127.0.0.1:5088 ──▶ app:app (Flask)
                 │        :5443  (独立绑卡页)    │──▶ gunicorn 127.0.0.1:5444 ──▶ app:app (绑卡服务)
                 └───────────────────────────────┘
                           │                        │
                           │                        ├─ Node.js (sentinel_bridge.js) → OpenAI Sentinel
                           ├─ 区域出口代理(CLIPROXY_*) → chatgpt.com / Stripe
                           └─ 可选外部桥（PAY153 / reg console，默认不启用）
```

- **店铺进程**：登录、下单 7 步流程、金额校验、与绑卡服务对接、支付记录与管理台。
- **绑卡进程**：`/card-flow/` 页面 + `/api/card-bind/*` 接口，接收原始卡号后在本机完成 PaymentMethod 绑定。
- 两个进程**共用同一套源码**，通过 `PORT` 与 `.env` 区分角色。

---

## 3. 目录结构与模块职责

| 文件 / 目录 | 职责 |
|---|---|
| `app.py` (~3.7k 行) | Flask 引导、Sentinel 封装、部分历史路由与批处理入口 |
| `shop_front.py` (~3.8k 行) | **店铺核心**：会话/用户、`quote → bind-card → refresh → commit` 流程、金额目标价校验、绑卡服务对接 |
| `shop_users.py` | 用户 / 积分账本 / 兑换码 / 支付记录；进程内锁 + 原子写 |
| `ph_checkout_protocol.py` (~2.8k 行) | Stripe 细节层：`payment_pages`、`elements/sessions`、`taxes`、`confirmation_tokens`、`payment_methods`、`setup_intents`、PI 挑战、错误映射 |
| `standalone_protocol_pay.py` | cslive 宿主结账主流程（init → taxes → confirm → approve → get）与付款后复核 |
| `checkout_link_extractor.py` (~1.6k 行) | Checkout 短链提取、promo 更新、Cloudflare 重试与出口轮换、Sentinel 头注入 |
| `local_checkout_bridge.py` | 本地提取器与店铺之间的桥接（不依赖外部服务） |
| `server_confirmation_token.py` / `stripe_checkout.py` / `provider_checkout.py` | Stripe 客户端构造、ConfirmationToken、上游 provider 适配 |
| `card_bind_session.py` | 用账号 AT 创建 SetupIntent、解析 Stripe 分片（LLC/IE）与 publishable key |
| `card_set_default.py` | 将绑定的 `pm_` 设为账号默认支付方式 |
| `card_checkout_context.py` | 绑卡上下文（账单地址模板、处理器实体等） |
| `sentinel.py` + `sentinel_bridge.js` + `sentinel_assets/` | 在 Node/V8 沙箱内生成 OpenAI Sentinel / so-token（内部经 curl 走代理） |
| `proxy_preflight.py` | 出口代理体检（国家、延迟、可用性） |
| `curl_ca_bundle.py` / `remote_browser.py` | curl CA 处理 / 远程浏览器辅助 |
| `login.html` / `shop.html` / `admin.html` / `console.html` | 前端页面（原生 HTML/JS，无框架） |
| `static/shop-*.css|js`、`shop-ui.js` | 店铺主题、仪表盘、流程 UI |
| `templates/card-flow.html`、`card-long-flow.html`、`protocol-pay.html` | 独立绑卡 / 长链 / 协议支付页面 |
| `static/card-flow*.js|css`、`protocol-pay.*` | 上述页面前端逻辑（AT 列表、代理池、卡片 Elements、任务轮询） |
| `deploy-reference/` | nginx 站点示例、systemd 单元示例、运行时版本 |
| `tests/` | 协议契约、金额诊断、绑卡会话、代理预检、运行时依赖等测试 |
| `data/`（**未随仓库发布**） | `users.json`（用户/账本/兑换码/支付记录）、`session-secret.key` |

---

## 4. 环境要求

- **Python** ≥ 3.10（推荐 3.10/3.11，本项目在 3.10.12 验证）
- **Node.js** ≥ 18（仅供 Sentinel 桥 `sentinel_bridge.js` 使用）
- **nginx**（TLS 反代）+ **systemd**（进程守护）
- 可用的**区域出口代理**（HTTP/SOCKS5，支持按地区选出口；见 `.env` 的 `CLIPROXY_*`）
- 依赖：`Flask` / `curl_cffi` / `gunicorn` / `requests` / `PySocks` / `certifi`（见 `requirements.txt`）

---

## 5. 快速开始

```bash
# 1) 代码与虚拟环境
git clone <your-repo> chatgpt-subscribe-studio
cd chatgpt-subscribe-studio
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2) 配置
cp .env.example .env
vi .env            # 至少填 FLASK_SECRET_KEY / CLIPROXY_* / CARD_BIND_ORIGIN

# 3) 生成会话密钥
python3 -c "import secrets;print('FLASK_SECRET_KEY='+secrets.token_hex(24))" >> .env

# 4) 前台启动（调试）
PORT=5088 .venv/bin/gunicorn -b 127.0.0.1:5088 -w 1 --threads 8 --timeout 300 app:app
```

浏览器打开 `https://<你的域名>/login` 注册第一个用户（管理台 `/admin`）。

### 生产启动（systemd + nginx）

参考 `deploy-reference/protocol-shop.service` 与 `deploy-reference/nginx-shop.conf`：

```ini
[Unit]
Description=Protocol Shop
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/protocol-card-binding
EnvironmentFile=/opt/protocol-card-binding/.env
ExecStart=/opt/protocol-card-binding/.venv/bin/gunicorn -b 127.0.0.1:5088 -w 1 --threads 8 --timeout 300 app:app
Restart=always
[Install]
WantedBy=multi-user.target
```

绑卡服务是**同一个应用的第二个实例**（不同端口/角色）：

```ini
ExecStart=/opt/card-bind-5443/.venv/bin/gunicorn -b 127.0.0.1:5444 -w 1 --threads 16 --timeout 300 app:app
```

nginx 把 `:443` 反代到店铺端口、`:5443` 反代到绑卡端口（示例见 `deploy-reference/`）。建议单 worker + `UMask=0077`，并让运行账号只拥有 `data/` 目录。

---

## 6. 配置项说明（`.env`）

| 变量 | 必填 | 说明 |
|---|---|---|
| `PORT` | ✅ | 本实例监听端口（店铺 5088 / 绑卡 5444 等） |
| `FLASK_SECRET_KEY` | ✅ | 会话签名密钥，务必随机生成且不要提交仓库 |
| `SHOP_ADMIN_PASSWORD` | ✅（推荐） | 管理台 `/admin` 口令。留空则读取 `data/admin_password.txt`，首次启动随机生成并写入该文件 |
| `CLIPROXY_USERNAME` / `CLIPROXY_PASSWORD` | ✅ | 出口代理凭据（用户名通常带地区路由段，如 `...-region-CL-sid-xxxx-t-10`） |
| `CLIPROXY_HOST_PH` / `_EG` / `_CL` / `_US` | ✅ | 各地区代理网关；留空回落到代码默认网关 |
| `CARD_BIND_ORIGIN` | ✅ | 绑卡服务地址。HTTPS 需有效证书；**仅回环地址可用 HTTP**（如 `http://127.0.0.1:5444`） |
| `CARD_BIND_PUBLISHABLE_KEY` | ➖ | Stripe 公钥（LLC 分片）；留空用代码默认。IE 分片公钥按 SetupIntent 指纹自动选择 |
| `CARD_BIND_ACCOUNT_EMAIL` | ➖ | 无账号上下文时的兜底邮箱 |
| `CARD_BIND_PROXY_REUSE_ATTEMPTS` 等 | ➖ | 各环节代理重试次数（1–10，默认 3） |
| `SET_DEFAULT_REQUEST_TIMEOUT` / `SET_DEFAULT_HELPER_TIMEOUT_SECONDS` | ➖ | 设置默认卡的单次/总超时（25 / 360 秒） |
| `PLUS_VERIFY_ATTEMPTS` / `PLUS_VERIFY_DELAY_SECONDS` | ➖ | 付款后订阅复核重试次数与间隔（15 / 2 秒） |
| `SHOP_TARGET_<REGION>_<PLAN>` | ➖ | 覆盖目标价（如 `SHOP_TARGET_EG_PRO20X=8771.92`） |
| `SHOP_TARGET_TOLERANCE` | ➖ | 目标价容差（默认 0.05，按最小货币单位） |
| `SHOP_AMOUNT_RETRY_BUDGET` | ➖ | 金额不符时回读权威总价 + 重试的时间预算（秒，默认 20） |
| `SHOP_ACCEPT_CARD_TAX` | ➖ | `1`（默认）允许按含属地税的结算价扣款；`0` 含税即停止确认 |
| `SHOP_CREDITS_PER_PAYMENT` | ➖ | 每次支付消耗的积分。`0`（**默认**）= 开通不消耗积分、不做积分拦截；设正数启用积分门槛 |
| `SHOP_CAPTCHA_PRESOLVE` / `CAPTCHARUN_API_KEY` / `CAPSOLVER_API_KEY` / `TWOCAPTCHA_API_KEY` | ➖ | cslive 的 hCaptcha 打码开关与平台令牌（不填则交由人工弹窗完成） |
| `PAY153_INTERNAL_BASE` / `PAY153_INTERNAL_KEY` | ➖ | 可选外部桥；**留空 = 使用内置本地提取器**（推荐） |
| `ACCOUNT_FILE` | ➖ | 绑卡服务的账号归档文件（默认 `./data/accounts.jsonl`） |
| `CURL_CA_ASCII_DIR` | ➖ | Windows 下 curl 原生 CA 缓存目录（非 Windows 忽略） |

> 所有凭据都应通过环境变量注入，**永远不要提交 `.env`**。

---

## 7. 使用指南

### 7.0 前置：注册、登录与积分

**开通必须登录**：所有 `/api/shop/*` 接口都要求登录态，未登录返回 `401 {"error": "LOGIN_REQUIRED"}`。首次使用先注册：

1. 打开 `/login` → 注册（邮箱 + 密码），注册接口限流（同 IP 5 次/窗口）；
2. 登录后进入店铺页，接口会返回 `credits_per_payment`（每次支付消耗的积分数）；
3. **积分门槛默认关闭**：`SHOP_CREDITS_PER_PAYMENT=0`（默认）表示**开通不消耗积分**、也不会因为积分为 0 被拦，新部署即可直接下单；
   如需启用积分制，把它设成正数（例如 `SHOP_CREDITS_PER_PAYMENT=2`），此时积分不足会返回：
   `{"error": "INSUFFICIENT_CREDITS", "message": "积分不足：本次支付需要 2 积分，当前 0 积分"}`；
4. 启用积分制后的积分来源：
   - 管理台 `/admin` → **调分（adjust）** 给用户加积分；
   - 管理台 `/admin` → **生成兑换码（create_codes）**，用户在页面兑换获得积分；
5. 积分退还（仅启用积分制时）：支付被判定为**未付款**结案时，系统按 `payment_refund` 退还本次消耗的积分（不自动退分的情况见 §11 的 `PAYMENT_UNRESOLVED`）。

> 未核实支付（`running / verification_required / pending_verification / unknown / pi_captcha_required / captcha_required`）会**锁定该账号**，阻止同一账号重复提交；管理员核对账单后在 `/admin` 里结案（已付款 / 未付款）。

### 7.1 店铺下单流程（7 步）

1. **验证账号** — 粘贴 ChatGPT Session JSON（含 `accessToken` 与 `sessionToken`），解析账号邮箱、当前套餐与 `account_id`。
2. **创建 Checkout 会话** — 选择协议通道（`csoai`=oaics / `cslive`）、付款地区、套餐；服务端经该区代理创建会话并回读税费。
3. **完成 Stripe 绑卡** — 卡号/有效期/CVC **整包交给独立绑卡服务**（本页不接触 Stripe.js），成功后返回 `pm_...`；勾选"跳过绑卡"可直接进入下一步（复购场景）。
4. **刷新 Checkout 金额** — 用 `pm_` 重读结算总价并与目标价做容差校验；不一致时返回原因分类与建议目标价。
5. **确认 Checkout** — 提交支付确认；上游要求人机验证时**弹出验证框**（hCaptcha），完成后自动继续。
6. **确认扣款** — 提交扣款并轮询任务状态。
7. **回调验证** — 回读订阅状态（付款后原 accessToken 失效，系统用 `sessionToken` 换新 AT 后复核）；生效则完成，否则保持"待核实"并阻断同账号重复下单。

> 已知限制：**协议引擎暂不提供"关闭自动续费"接口**，前端对应选项不可勾选。

### 7.2 独立绑卡页 `/card-flow/`

- **AT 列表**：一行一个 `accessToken`（或粘贴 session JSON），支持文件导入与批量并发；
- **绑卡代理池**：一行一个代理，支持 `http://user:pass@host:port`、`user:pass@host:port`、`host:port@user:pass`、`host:port:user:pass`、`host:port` 五种写法；
- **卡片输入**：Stripe Elements（卡号/有效期/CVC），**卡号整包 POST 到绑卡服务**；
- 结果区展示每个账号的 `pm_`、`Plus 待检测`、`Bind + link`（绑卡 + 生成 checkout 长链）等状态。

### 7.3 协议通道怎么选

| 通道 | 结账类型 | 端点特征 | 适用 |
|---|---|---|---|
| `cslive` | Stripe 托管结账 | `cs_live_*`，`payment_pages/{cs}/init|confirm`、`approve` | 默认通道（CL/EG/US 等） |
| `oaics` | 自定义结账（Elements + ConfirmationToken） | `oaics_*`，`/payments/checkout/taxes`、`/v1/confirmation_tokens`、`/payments/checkout/confirm` | 菲律宾（PH）等低价区 |

### 7.4 管理台与管理员密码

管理台 `/admin` 提供：用户列表与积分调整（`adjust`）、启停（`status`）、改密（`password`）、备注（`note`）、兑换码生成/停用（`create_codes` / `disable_code`）、**支付结案**（`resolve_payment`：已付款 / 未付款，未付款自动退分）。

管理台路径：`/admin`（用户侧登录页 `/login`）。

**本仓库不含任何默认管理员口令**，也没有硬编码密码。口令按以下优先级解析：

1. 环境变量 `SHOP_ADMIN_PASSWORD`（推荐，生产环境务必显式设置）；
2. 文件 `data/admin_password.txt`（权限 600）；
3. 以上都没有时，**首次启动随机生成** `secrets.token_urlsafe(12)` 并写入 `data/admin_password.txt`。

查看自动生成的口令：

```bash
cat data/admin_password.txt          # 首次启动后才会生成
# 或显式指定（推荐）
echo "SHOP_ADMIN_PASSWORD=$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')" >> .env
systemctl restart protocol-shop
```

安全要点：

- `data/` 已被 `.gitignore` 忽略，**切勿**把 `admin_password.txt`、`.env` 提交到仓库或打包分发；
- 换口令只需改 `SHOP_ADMIN_PASSWORD` 后重启；清空该变量则回退到文件中的值；
- 管理台会话用 `FLASK_SECRET_KEY` 签名，两者都应独立随机生成。

---

## 8. 地区 / 套餐 / 价格配置

目标价 = **该区含税公示价签 ÷ (1 + 当地 VAT)**：

| 地区 | VAT | Plus | Pro 5x | Pro 20x |
|---|---|---|---|---|
| PH | 12% | 982.14 PHP | 5,794.64 PHP | 8,919.64 PHP |
| EG | 14% | 877.18 EGP | 4,736.84 EGP | **8,771.92 EGP** |
| CL | 19% | 16,798 CLP | 86,365 CLP | 168,059 CLP |
| US | 0% | 20.00 USD | 100.00 USD | 200.00 USD |

- 覆盖方式：`.env` 中 `SHOP_TARGET_<REGION>_<PLAN>=<值>`（未配置的地区/套餐需先补代码默认值）。
- **零小数币种**（CLP/JPY/KRW/VND 等）已在换算中特殊处理，不会做 ×/÷100。
- 卡若带属地税（EG 14%、CL 19%），结算价回到含税档（EG Pro20x → 10,000 EGP）；`SHOP_ACCEPT_CARD_TAX=1` 按实际金额扣款，`=0` 停止确认。

---

## 9. 数据与备份

| 路径 | 内容 |
|---|---|
| `data/users.json` | 用户、积分账本、兑换码、支付记录（原子写） |
| `data/session-secret.key` | 本地会话加密密钥（首次启动生成） |
| `data/accounts.jsonl` | 绑卡服务的账号归档（可选） |

备份：定期复制整个 `data/`；升级前 `cp -a data data.bak-$(date +%F)`。

---

## 10. 测试

```bash
.venv/bin/python -m pytest tests/ -q          # Python 测试
node --check static/card-flow-logic.js        # 前端逻辑语法检查
```

覆盖：协议契约、绑卡会话、金额诊断、代理预检、应用安全与载荷上限、运行时依赖等。

---

## 11. 常见错误码与排查

| 错误 | 含义 | 处理 |
|---|---|---|
| `PAYMENT_UNRESOLVED` | 该账号有"未核实支付"记录，阻断新下单 | 管理台按证据结案（已付款/未付款），或核对账单后放行 |
| `QUOTE_EXPIRED` | 报价已消费/过期，或会话 token 与建单时不一致 | 重新从第 1 步下单 |
| `AT_INVALIDATED_OR_EXPIRED` | accessToken 被上游吊销（付款后/重新登录后常见） | 系统会用 `sessionToken` 换新 AT 并重试绑卡一次；仍失败则重新粘贴 session |
| `CHECKOUT_EXPECTED_AMOUNT_MISMATCH` | 刷新后的结算价与目标价不符 | 看 `amount_diag.reason`：`CARD_TAX_ACCEPTED`（属地税）/ 区域价不符 / 上游调价；必要时用 `suggested_target` 更新价表 |
| `PRORATION_NO_CREDIT` | 升级预览无可抵扣余额（免费试用号升级常见） | 属正常情况；如需全价放行按需调整守卫 |
| `PAY153_HTTP_502` | 外部桥（PAY153）不可达 | 保持 `PAY153_INTERNAL_KEY` 为空使用内置提取器，或填写正确地址 |
| `PROXY_LINE_n: PROXY_FORMAT_INVALID` | 代理池第 n 行格式非法 | 按 7.2 的 5 种格式修正 |
| `CARD_BIND_UPSTREAM_UNAVAILABLE` | 店铺连不上绑卡服务 | 检查 `CARD_BIND_ORIGIN`、绑卡实例、回环 HTTP 是否允许 |
| `SETUP_INTENT_FAILED` / `SETUP_STATUS_*` | Stripe 侧绑卡失败（拒卡/限流/需验证） | 429 `Too many payment method attempts` 为账号级限流：换账号或等待数小时，不要反复重试 |
| `BUILTIN_PROXY_NOT_CONFIGURED` | 缺 `CLIPROXY_*` | 补全 `.env` 后重启 |

**通用排查顺序**：① 该地区出口是否通（`proxy_preflight.py`）→ ② 结算价与目标价（`amount_diag`）→ ③ 绑卡服务日志 → ④ 上游错误码（`decline` / `payment_intent_authentication_failure`）。

---

## 12. 安全与合规

- 仓库**不含**真实凭据：`.env`、`data/`、备份与日志已剔除；Stripe 公钥替换为占位符，使用前请填自己的。
- 代理、打码平台、Stripe 密钥全部经环境变量注入；每次部署生成独立的 `FLASK_SECRET_KEY`。
- 再次强调：请确认你的使用方式符合 OpenAI/Stripe 服务条款与当地法律，**仅用于研究与学习**。

---

## License

MIT，见 [LICENSE](./LICENSE)。
