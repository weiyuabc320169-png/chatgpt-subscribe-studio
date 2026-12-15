# 协议 + 后端 + 奶油风前端 · 完整交付

这是整合好的完整项目，不是前端补丁。解压后只有一个 `protocol-card-binding/` 项目目录，无需再与之前的前端更新包手动拼接。

## 包含内容

- 全部协议、Checkout、绑卡、付款与验证模块，以及 `app.py`、`shop_front.py`、`shop_users.py`。
- 奶油风开通、升级、登录、客户控制台、管理员页面及配套 `static/shop-*` 资源。
- 原有内部协议工具的 `templates/`、`static/`、Sentinel 资源和公共 CA 证书。
- 依赖清单、离线测试、部署参考、配置示例及本次更新的文件哈希清单。

完整源码不等于内置生产密钥。为保护账户和账本，本包不含真实 `.env`、用户数据、管理员密码、支付凭据、日志、缓存或虚拟环境。

## 已有服务器更新

1. 先备份现有源码、`.env`、整个 `data/`、Nginx 配置和服务配置。
2. 将本包项目目录中的文件整体覆盖到现有项目目录；不要删除或覆盖原 `.env` 和 `data/`，也不要使用镜像删除选项清理目录。
3. 在原虚拟环境中安装 `requirements.txt`。保留原代理、绑卡服务地址、证书及密钥配置。
4. 将 `deploy-reference/nginx-shop.conf` 新增的 `/static/shop-*` 资源规则合入当前站点配置，保留原域名、TLS、内部协议挂载和其他服务规则。不要直接用参考文件覆盖线上站点配置。
5. 在服务器执行 `nginx -t`，成功后重载 Nginx 并重启原应用服务。确认 `/login` 及页面 CSS/JS 都返回正确内容，不是登录页重定向或 404。

现有应用若启用共享注册会话，新版已允许主站的五个样式/显示脚本文件在未登录时加载；没有放开其他内部协议资源或 API 的登录保护。

## 全新环境启动

从项目目录执行：

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
chmod 600 .env
```

只在首次安装时复制示例；已有 `.env` 不要覆盖。按 `USER-SYSTEM.md` 配置管理员/会话设置、代理用户名与密码及 `CARD_BIND_ORIGIN`。远端绑卡服务需要有效 HTTPS 证书，私有 CA 可通过 `CARD_BIND_CA_BUNDLE` 指定；不得关闭证书校验。未配置真实上游时，页面和用户体系可以启动，但不能完成真实绑卡与付款。

本机查看页面：

```bash
.venv/bin/python app.py
```

默认监听 `127.0.0.1:5088`。生产部署请使用 `deploy-reference/protocol-shop.service` 的单 worker Gunicorn 方式；按 `README.md` 和 `USER-SYSTEM.md` 核对运行账户、路径、数据权限及内部服务配置后再启用。不要直接公开 Flask 开发服务器。

## 验证范围

本包提供可重现的离线测试，不包含真实扣款或生产部署验证。前端桌面/手机布局与交互已在此前改版中验证；本次额外验证主站资源在共享会话开启时仍可加载，且内部资源保护不变。

```bash
.venv/bin/python -m unittest discover -s tests
node tests/test_shop_ui_security.js
node tests/test_card_flow_logic.js
node tests/test_payment_ui_recovery.js
```

测试请在隔离副本运行，不要使用线上环境或用户数据。用户体系集成测试的离线配置见 `UI-UPDATE.md`。确切测试结果与全包文件哈希见 `MANIFEST.json`。

本次完整包检查结果：191 项单元测试通过（含 9 项应用安全检查）、47 项用户体系集成检查通过、3 项 JavaScript 检查通过；37 个 Python 源文件语法检查通过。

`MANIFEST-REPAIR.json` 记录原始附件修复版的信息，属于历史记录；当前整合版本以重新生成的 `MANIFEST.json` 为准。
