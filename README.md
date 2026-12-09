# 🧩 DinoWebCaptcha

六种验证码，提供 PHP、Node.js、Python、Java 和 Go 后端。五个版本共用 HTTP 协议、SQLite 数据表和 Node.js 动态 JS 构建器。选一个验证后端即可。

| 模式 | 参数 | 操作 |
| --- | --- | --- |
| 直线滑块 V1 | `slider` | 拖动滑条，让拼图块对齐缺口 |
| 弧形滑块 V2 | `slider-v2` | 沿弧线拖动并旋转拼图块，使其对齐缺口 |
| 点击 | `click` | 点击按钮完成基础验证 |
| 曲线 | `curve` | 拖动滑条，使虚线与题图曲线重合 |
| 文字点选 | `text` | 按提示依次点击三个汉字 |
| 图标点选 | `icon` | 根据提示依次点击三个图标 |

两种滑块共用香蕉、苹果、葡萄、梨、草莓和滑板等轮廓。图标点选会随机显示八个不同轮廓。

## 🚀 启动

在仓库根目录安装 JS 构建依赖并生成本机密钥，然后任选一种后端。

```sh
export DINO_SECRET="$(openssl rand -hex 32)"
npm ci

# PHP 8.2+，启用 PDO SQLite、OpenSSL 和 zlib
php -S 127.0.0.1:8080 -t php/public php/router.php

# Node.js 24.2+，运行时使用内置 SQLite
npm start

# Python 3.11+，需要 SQLite 3.35+
python -m venv .venv
. .venv/bin/activate
pip install -r python/requirements.txt
python python/server.py

# Java 21+ 和 Maven 3.9+
mvn -f java/pom.xml package
java -Djava.awt.headless=true -jar java/target/dinocaptcha-1.0.0.jar

# Go 1.26+
mkdir -p var
(cd go && go build -o ../var/dino-go .)
./var/dino-go
```

五种后端的示例端口依次为 `8080` 到 `8084`。PHP 所需的 SQLite 版本为 3.35+。管理后台是可选的本机服务，详见 [部署指南](docs/DEPLOYMENT.md)。 [Node.js SQLite 文档](https://nodejs.org/api/sqlite.html)

## 🔌 接入业务页面

将 `/load.js`、`/widget-chunks/`、`/hashwx.wasm` 和 `/api/` 接到业务页同一源，在 HTTPS 或本机开发环境中加载组件。

```html
<form method="post" action="/signup">
  <input type="hidden" name="captcha_token" id="captcha-token">
  <div id="captcha"></div>
  <button id="submit" disabled>提交</button>
</form>
<script src="/load.js"></script>
<script>
  DinoCaptcha.mount('#captcha', {
    mode: 'slider',
    onSuccess(token) {
      document.querySelector('#captcha-token').value = token;
      document.querySelector('#submit').disabled = false;
    }
  });
</script>
```

业务后端在执行受保护的操作之前调用 `POST /api/token` 核销令牌。令牌有效期为 120 秒，可核销一次。调用示例见 [部署指南](docs/DEPLOYMENT.md)，字段和 v6 封包见 [接口协议](docs/API.md)。

## 🛠️ 源码与构建

- `php/public/api/` 把初始化、出题、校验、核销分别实现在四个 PHP 文件。共同的输入、存储和加解密逻辑位于 `php/src/`。
- `node/`、`python/`、`java/` 和 `go/` 原生实现验证流程、存储、加密和题图生成。
- `web/widget.src.js` 是浏览器源码。客户端请求 `/load.js` 后完成一次资源 HashWX PoW，再在同一响应内获取本代的 5–8 个加密 JS 分块。构建沿用原版随机标识符、分块 AES-GCM 和 SHA-256 校验。运行 `npm run build` 可在 `var/widget-build/` 查看构建样例。
- 加载器和分块合计限 200,000 个未压缩字节，按实际大小发布。
- `tests/contract.py` 对五个后端执行真实 HTTP 契约测试。`.github/workflows/ci.yml` 配置 GitHub Actions。

## 🔄 自动换代与管理后台

后端、管理后台和换代进程共用 `DINO_DB`。运行 `npm run rotate` 启动长驻换代进程，运行 `npm run admin` 查看状态、调整配置和管理题图。升级旧配置表和安装为系统服务的步骤见 [部署指南](docs/DEPLOYMENT.md#数据库结构与升级)。

## 🛡️ 环境数据和风控

浏览器在加密封包内提交全部 17 项环境信号和指纹摘要。摘要加入系统版本、浏览器版本、CPU 逻辑核心数和可用的内存估计。设备原始值只在浏览器内部参与哈希。系统同时检查地区、请求频率、自动化与能力信号、JS 代和会话状态。部署方应在业务站点的隐私说明中披露实际采集用途。

浏览器须先通过一次性蜜罐握手与 HashWX 工作量证明，再获取题面。来源和设备的短期信誉分会调整工作量难度。本项目使用多维限流和一次性会话。默认每代运行一小时，提前 10 分钟开始下发新代。当前代累计 500 次成功验证后换代。生产环境运行 `npm run rotate`，即使没有 Widget 请求也会自动检查。旧代在过渡期可继续初始化，计入额外的 IP 限流权重，已签发的短期会话可正常完成。点击模式适合低风险交互，本身无法区分真人与脚本。

HashWX 1.0.0 的独立许可、来源和对应源码见 [第三方组件说明](vendor/hashwx/README.md)。

协议 v6 在握手中逐项加密环境字段和指纹摘要，并对单会话请求限流。来源 IP 变化会增加会话限流消耗。

## 📄 许可

本项目采用 [DinoWebCaptcha 非商业软件许可 1.0](LICENSE)。本许可允许非商业使用、修改和再分发。商业使用须另行取得权利人的书面许可。

- **署名**。分发或向他人提供服务时，注明 DinoWebCaptcha 并附原项目地址。分发副本时须同时保留版权声明和许可证。
- **标明修改**。分发或提供修改版时，注明该版本经过修改，在随附文档或变更日志中简述改动，并保留已有的修改标注。

此前按 MIT 许可发布的版本仍适用当时的许可。
