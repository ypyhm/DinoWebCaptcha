# 🧩 DinoWebCaptcha

五种验证码，提供 PHP、Node.js、Python、Java 和 Go 后端。五个版本共用 HTTP 协议、SQLite 数据表和 Node.js 动态 JS 构建器。选一个验证后端即可。

| 模式 | 参数 | 操作 |
| --- | --- | --- |
| 直线滑块 V1 | `slider` | 拖动滑条，让拼图块对齐缺口 |
| 弧形滑块 V2 | `slider-v2` | 沿弧线拖动并旋转拼图块，使其对齐缺口 |
| 曲线 | `curve` | 分别调整两条滑杆，使虚线与深色实线重合 |
| 文字点选 | `text` | 按提示依次点击 3–4 个汉字 |
| 图标点选 | `icon` | 根据提示依次点击三个图标 |

两种滑块共用香蕉、苹果、葡萄、梨、草莓和滑板等轮廓。图标点选会随机显示八个不同轮廓。

文字点选每题随机摆放 6–9 个字，混用五套字形，随机绘制空心描边字，并逐字改变角度和局部笔画形状。 [字形来源与许可](shared/text-glyphs-LICENSE.txt)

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
java -Djava.awt.headless=true -jar java/target/dinocaptcha-9.8.0.jar

# Go 1.26+
mkdir -p var
(cd go && go build -o ../var/dino-go .)
./var/dino-go
```

五种后端的示例端口依次为 `8080` 到 `8084`。PHP 所需的 SQLite 版本为 3.37+。管理后台是本机服务，可用于登记生产站点。 [部署指南](docs/DEPLOYMENT.md) · [版本记录](CHANGELOG.md) · [安全报告](SECURITY.md)

## 🔌 接入业务页面

将 `/load.js`、`/widget-chunks/`、`/hashwx.wasm` 和 `/api/` 接到业务页同一源，在 HTTPS 或本机开发环境中加载组件。

根目录展示部署状态、许可证和仓库链接。在线演示默认关闭。使用正式页面 Origin 注册独立演示应用，再通过管理后台开启。

```sh
DINO_DB=/var/lib/dino/captcha.sqlite node demo/register.cjs https://example.com --enable
```

演示位于 `/demo.html`，每种题型都有独立站点密钥。关闭演示时入口隐藏，演示应用也停止签发。管理后台可导出行为模型为 `.modal` 文件，内容为版本化 JSON 和分组聚合基线。

滑块和弧形滑块均显示两个缺口。遇到答案错误或题目过期时，组件会等待 1.5 秒再自动换题一次。系统启用减少动态效果时，验证面板直接打开。

```html
<form method="post" action="/signup">
  <input type="hidden" name="captcha_token" id="captcha-token">
  <div id="captcha"></div>
  <button id="submit" disabled>提交</button>
</form>
<script src="/load.js"></script>
<script>
  DinoCaptcha.mount('#captcha', {
    siteKey: 'signup-web',
    purpose: 'signup',
    onSuccess(token) {
      document.querySelector('#captcha-token').value = token;
      document.querySelector('#submit').disabled = false;
    }
  });
</script>
```

先在管理后台登记站点、Origin 和用途，开发环境也需要登记。业务后端在执行受保护操作前使用应用密钥核销令牌，并核对站点、用途和受众。令牌有效期为 120 秒，可核销一次。 [部署指南](docs/DEPLOYMENT.md) · [接口协议](docs/API.md)

可在同一页面挂载多个组件，每次调用 `DinoCaptcha.mount()` 时指定各自的容器、`siteKey`、`purpose` 和 `onSuccess`。应用后端使用对应的 `app_secret` 核销令牌。应用策略与密钥可在管理后台的「应用管理」中维护。

## 🛠️ 源码与构建

- `php/public/api/` 把初始化、出题、校验、核销分别实现在四个 PHP 文件。共同的输入、存储和加解密逻辑位于 `php/src/`。
- 五种后端原生实现验证、存储和加密，并共用 `node/boards.mjs` 题图渲染器。PHP、Python、Java 和 Go 通过本机常驻服务调用渲染器、站点策略及 PoW 校验器。
- `web/widget.src.js` 是浏览器源码。客户端请求 `/load.js` 并完成资源 PoW 后，会收到本代的 3–5 个加密 JS 分块。构建沿用原版随机标识符、分块 AES-GCM 和 SHA-256 校验。运行 `npm run build` 可在 `var/widget-build/` 查看构建样例。
- 加载器和分块合计限 200,000 个未压缩字节，按实际大小发布。
- `tests/contract.py` 对五个后端执行真实 HTTP 契约测试。`.github/workflows/ci.yml` 配置 GitHub Actions。

## 🔄 自动换代与管理后台

后端、管理后台和换代进程共用 `DINO_DB`。运行 `npm run rotate` 启动长驻换代进程，运行 `npm run admin` 查看状态、调整配置和管理题图。升级旧配置表和安装为系统服务的步骤见 [部署指南](docs/DEPLOYMENT.md#数据库结构与升级)。

## 🛡️ 环境数据和风控

浏览器在初始化时逐项加密并上传 17 项环境信号与 7 项原始指纹字段。服务端在解密后计算信誉评分使用的指纹摘要。来源 IP 变化会增加会话限流消耗。

初始化直接下发工作量证明参数。浏览器完成证明后获取题面。来源和设备的短期信誉分会调整工作量难度。本项目使用多维限流和一次性会话。默认每代运行一小时，提前 10 分钟开始下发新代。当前代累计 500 次成功验证后换代。生产环境运行 `npm run rotate`，即使没有 Widget 请求也会自动检查。旧代在过渡期可继续初始化，计入额外的 IP 限流权重，已签发的短期会话可正常完成。题图变化用于提高自动求解的成本。高价值业务应叠加业务会话约束、频率控制或独立的机器人防护。

HashWX 1.0.0 的独立许可、来源和对应源码见 [第三方组件说明](vendor/hashwx/README.md)。

🧩 无法运行 WebAssembly 的浏览器使用 SHA-256 完成资源下载和答题的工作量验证。服务端将此类会话的答题工作量提高至至少 40,000 档。

## 📄 许可

本项目采用 [DinoWebCaptcha 非商业软件许可 1.0](LICENSE)。本许可允许非商业使用、修改和再分发。商业使用须另行取得权利人的书面许可。

- **署名**。分发或向他人提供服务时，注明 DinoWebCaptcha 并附原项目地址。分发副本时须同时保留版权声明和许可证。
- **标明修改**。分发或提供修改版时，注明该版本经过修改，在随附文档或变更日志中简述改动，并保留已有的修改标注。

此前按 MIT 许可发布的版本仍适用当时的许可。
