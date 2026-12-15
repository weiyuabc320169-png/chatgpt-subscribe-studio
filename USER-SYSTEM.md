# 用户体系与积分结算（安全修复版）

客户可注册、兑换卡密并查看自己的积分与充值记录。开通/升级实际提交前默认扣 **2 积分**。只有能确定付款未发生的失败会自动退分；结果不确定时必须人工核实。

## 1. 应用入口

| 地址 | 说明 |
| --- | --- |
| `/login` | 客户登录 / 注册 |
| `/console` | 我的控制台：余额、卡密、分页记录与完整累计数据 |
| `/admin` | 管理员：用户、分页流水与待核验支付 |
| `/` | 开通新套餐（需登录） |
| `/upgrade/` | 升级套餐补差价（需登录） |

管理员密码从部署环境的 `SHOP_ADMIN_PASSWORD` 读取；未提供时写入私有的 `data/admin_password.txt`。本包不含密码、真实账户或运行时数据。换密码会使原管理员会话失效。

## 2. 规则

1. **按次扣分**：开通 `/api/shop/commit` 与升级 `/api/shop/upgrade/commit` 在创建后台任务前扣分。账本按 `job_id` 原子写入；单进程内先锁定账号/订单，防止并发重复提交。旧的 `/api/shop/pay` 已返回 410，不再绕过积分。
2. **积分不足**：接口返回 `402` + `INSUFFICIENT_CREDITS`，前端直接提示去控制台兑换卡密。
3. **已确定失败自动退分**：准备阶段失败、金额校验失败、上游明确拒绝，或账号已是目标套餐无需再付款时，退还该任务积分；按 `job_id` 幂等。
4. **结果未知先核账**：发出付款请求后超时、3DS 待验证、升级状态暂未同步及服务重启后的中断任务都不自动退分，且同一上游账号再次提交会被拒绝。管理员核对真实付款记录后，在 `/admin` 把任务标记“已支付”或“未支付”；后者一次性退分。不要仅根据页面超时提示再次付款。
5. **卡密**：管理员在 `/admin` 批量生成（可设每张积分数，默认 10），客户在 `/console` 兑换成积分；
   一张卡密只能兑换一次，兑换后记录兑换人。
6. **访问隔离**：订单、任务、3DS 验证上下文与登录用户绑定；改密码或停用用户后旧会话失效。后台显示注册邮箱/备注时按 HTML 属性转义。

## 3. 环境变量（都可选）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SHOP_ADMIN_PASSWORD` | 无（缺失时自动生成到 `data/admin_password.txt`） | 管理员密码 |
| `SHOP_CREDITS_PER_PAYMENT` | 2 | 每次协议支付消耗积分 |
| `SHOP_DEFAULT_CODE_CREDITS` | 10 | 生成卡密没写面值时的默认积分数 |
| `SHOP_REGISTER_BONUS_CREDITS` | 0 | 注册赠送积分 |
| `SHOP_USER_SESSION_SECRET` | 无（用 `data/session-secret.key` 自动生成） | 会话签名密钥，≥32 位 |
| `SHOP_USER_DATA_DIR` | `<项目>/data` | 数据目录 |
| `CARD_BIND_ORIGIN` | 无；缺失时绑卡返回 503 | 绑卡服务地址；远端仅支持证书匹配的 HTTPS，或本机回环 HTTP |
| `CARD_BIND_CA_BUNDLE` | 系统 CA | 可选私有 CA 文件路径；**不能关闭证书校验** |

保持项目运行在 **单个 Gunicorn worker**（参考 unit 为 `-w 1 --threads 8`）：账号级提交锁与付款任务在进程内，JSON 账本的锁也只覆盖单进程。扩容至多个 worker 或多个节点之前必须迁移至支持事务/唯一键的共享数据库和队列。

## 4. 数据与接口

数据文件：`data/users.json`（0600，目录 0700，原子写入）；包含 `users`、`ledger`、`codes`、`payments`。账本读取损坏时会报错并停止写入，不会把原有余额覆盖成空库。积分累计基于保留的全量账本而不是近期页面数据；备份与恢复时保留整份 `data/`，不要仅复制源码。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/shop/user/register` | 注册并登录（限流 5/分钟/IP） |
| POST | `/api/shop/user/login` | 登录（限流 10/分钟/IP） |
| POST | `/api/shop/user/logout` | 退出 |
| GET | `/api/shop/user/session` | 当前用户 + 积分 + 最近 100 条流水 |
| POST | `/api/shop/user/redeem` | 卡密兑换积分 |
| GET | `/api/shop/user/records?limit=100&offset=0` | 我的分页充值记录、积分流水与完整累计汇总 |
| POST | `/api/shop/admin/login` | 管理员登录（限流 8/分钟/IP） |
| GET | `/api/shop/admin/overview?limit=100&offset=0` | 用户累计汇总、分页充值记录与流水、近期卡密 |
| POST | `/api/shop/admin/user` | 原管理操作及 `resolve_payment`（`job_id`，`outcome=paid/not_paid`） |

## 5. 部署与自测

该压缩包只提供脱敏源码，**没有替换服务器文件或验证实际支付**。部署时先备份线上源码、`.env`、`data/`、现有 Nginx 配置与 service unit，再仅复制本包源码。保持现有密钥和数据，不要用示例 `.env` 覆盖生产配置。先核实绑卡服务证书与域名：如原来通过自签名的 IP 加不验证 TLS 访问，需要为该服务配置有效的域名证书，或私有 CA + 带域名/IP SAN 的证书，再设置 `CARD_BIND_ORIGIN`/`CARD_BIND_CA_BUNDLE`；否则新的安全默认值会使绑卡返回 503，**不要为了绕过检查重新开启不验证证书**。参考 unit 不再以 root 跑 Gunicorn：先创建无登录权限的 `protocolshop` 系统账号，核实它能读取应用代码和虚拟环境，只把项目 `data/` 及现有数据文件的属主安全地改给该账号（目录 0700、文件 0600），**不要递归改变 `.env`、密钥或项目目录其他文件的属主**。systemd 会在切换运行用户前加载 root 持有的 `EnvironmentFile`。若路径或其他内部服务的权限不兼容，应先在副本测试并修复，再安装 unit；切勿仅替换 unit 导致服务起不来。检查实际 Nginx 仍按路径代理且默认 404；未使用的老 API 不应直接对公网开放。

在隔离副本设置临时 `SHOP_USER_DATA_DIR` 和测试代理配置后运行：

```bash
PYTHONPATH="$PWD:$PWD/tests" .venv/bin/python -m unittest -v \
  test_card_bind_session test_checkout_payload_limits test_protocol_contract \
  test_proxy_preflight test_runtime_dependencies test_unified_flow \
  test_shop_payment_security test_shop_users_hardening test_app_security
CLIPROXY_USERNAME=fixture CLIPROXY_PASSWORD=fixture \
  CLIPROXY_HOST_US=127.0.0.1 CLIPROXY_HOST_PH=127.0.0.1 \
  .venv/bin/python tests/test_user_system_live.py
node tests/test_shop_ui_security.js
```

以上均是使用临时数据和替身上游的离线测试，不证明生产支付成功。上线后先核对健康页、注册登录、管理员账号、旧 API 410、订单属主隔离与权限；对真实付款只在明确批准的维护窗口另行验证。若此前密码已发到聊天记录，请在生产环境更换并撤销临时 root 公钥。
