# 奶油风前端更新

五个主页面已完成奶油风更新，协议、接口、支付提交逻辑及用户数据保持原实现。整合完整版另补齐主站静态资源的访问规则与部署参考，不改变支付业务。

## 更新内容

- 开通、升级、登录、控制台、管理页统一暖奶油底色、焦糖色按钮、柔和圆角与间距。
- 导航与页面左右对齐；表单分区、金额摘要、统计卡片和记录表格层级更清晰。
- 增加页面入场、按钮反馈、登录/注册切换、步骤状态与验证面板过渡；支持系统「减少动态效果」。
- 手机端自动切换单列布局，宽表格在卡片内横向滚动；运行日志可展开查看。

## 完整版使用方式

当前完整成品包已包含原协议、后端及新版前端，无需另行合并之前的前端补丁。部署请按 `DELIVERY.md` 将完整项目覆盖到原同名目录，保留线上 `.env` 与 `data/`，不要清空原目录。Nginx 站点必须允许新增的五个 `/static/shop-*` 资源；参考规则已包含在本包中。

新增资源都由本项目 `/static/` 提供，无新增 CDN、字体下载或前端依赖。若部署层设置了页面缓存，请更新缓存后刷新浏览器。

## 文件与样式入口

- `shop.html`、`upgrade.html`、`login.html`、`console.html`、`admin.html`
- `static/shop-theme.css`：公共颜色、字体、间距、控件和动态效果偏好。
- `static/shop-flow.css`：开通与升级流程。
- `static/shop-auth.css`：登录与注册。
- `static/shop-dashboard.css`：控制台与管理页。
- `static/shop-ui.js`：仅同步进度显示与切换按钮的辅助访问状态，无接口请求或支付操作。

## 验证

```bash
node tests/test_shop_ui_security.js
node tests/test_payment_ui_recovery.js
```

已用隔离的本地测试账户验证注册、登录、控制台、管理员登录、手机布局和动态效果。步骤动画以模拟状态验证，没有进行真实绑卡、扣款或 3DS 验证。

用户体系离线测试需要测试用代理配置才能通过升级入口的配置检查；真实网络路径由测试脚本桩替代。不要为运行该测试填入线上凭据：

```bash
env -i PATH="$PATH" HOME=/tmp \
  CLIPROXY_USERNAME=offline-test-user \
  CLIPROXY_PASSWORD=offline-test-password \
  CLIPROXY_HOST_PH=127.0.0.1:9 \
  .venv/bin/python tests/test_user_system_live.py
```

Python 路径请按现有虚拟环境位置调整。该测试自行创建临时数据目录，不使用线上账本。

本次验证结果：两项前端检查通过；上述隔离配置下，用户体系离线测试 47 通过 / 0 失败。
