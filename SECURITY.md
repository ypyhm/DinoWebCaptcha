# 🛡️ 安全报告

请在 GitHub 仓库的 Security 页使用 **Report a vulnerability** 提交私密报告。若该入口未启用，请通过 GitHub 联系维护者，先说明需要私密报告渠道。 [仓库 Security](https://github.com/ypyhm/DinoWebCaptcha/security) · [维护者](https://github.com/ypyhm)

报告可包含受影响版本、语言后端、配置前提、影响和最小复现步骤。请移除应用密钥、访问令牌、访客指纹和生产数据。测试请使用自己管理的实例。

安全修复面向最新发布版本。部署时隔离 SQLite 和管理面，核销接口仅供业务后端调用。请为每项敏感操作核对对应的 `site_key`、`purpose`、`origin` 和 `audience`。 [部署指南](docs/DEPLOYMENT.md) · [接口协议](docs/API.md)

验证码为自动化增加成本。敏感操作可使用签名业务绑定，将核销与用户会话及待执行操作对应起来，再由业务端执行频率和风险检查。 [业务会话绑定](docs/API.md#业务会话绑定)
