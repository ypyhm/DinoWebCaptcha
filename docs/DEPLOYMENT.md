# 🚀 部署指南

## 📦 准备生产环境

1. 选择一个后端。将仓库放在业务站点的公开目录之外，数据库和密钥仅供服务进程读取。
2. 生成并保存 `DINO_SECRET`。同一个服务实例的所有后端进程使用同一部署密钥，生产业务核销端各自使用其应用密钥。
3. 用 `DINO_DB` 设置本机持久磁盘上的 SQLite 文件绝对路径。服务账户必须能写入数据库所在目录。SQLite 会在同目录创建 WAL 文件。
4. 将接口和 Widget 接到业务站点的同一 HTTPS 源。默认每个 IP 每分钟最多 90 个浏览器接口请求。初始化最多 45 次，取题最多 24 次，提交最多 24 次。指纹出题每分钟限 120 个权重点，环境风险信号可增加单次权重。保留反向代理真实地址。

所有版本部署前在仓库根目录运行 `npm ci`，动态混淆构建需要 Node.js 24.2+。升级时同步部署后端、共享协议和 `web/`。新数据库会按 `shared/schema.sql` 自动建表。使用旧配置表的实例需执行下方升级步骤。

Widget 在浏览器中通过 `blob:` 脚本组装。同源业务页的 CSP 应允许 `script-src 'self' blob: 'wasm-unsafe-eval'` 中的来源和选项、同源 `connect-src` 以及 Widget 注入的样式。将 `/load.js`、`/widget-chunks/` 和 `/hashwx.wasm` 接入同源。加载器请求会检查换代阈值。生产环境请同时运行独立换代进程，让它提前完成构建。保留加载器的 `Cache-Control: no-store`，并在接入流量前确认首代已构建。

根目录与 `/LICENSE` 始终可访问。需要公开演示时，用同一数据库运行 `node demo/register.cjs https://example.com --enable`。演示位于 `/demo.html`，也可在管理后台开关。关闭后页面和演示应用停用，其他已登记应用保持可用。

| 环境变量 | 用途 |
| --- | --- |
| `DINO_SECRET` | 必填。至少 32 字节，用于来源、指纹与限流标识。常驻工作进程使用同一值 |
| `DINO_DB` | 可选。SQLite 文件路径，默认位于仓库或当前工作目录下的 `var/` |
| `HOST` / `PORT` | Node.js、Python、Java 和 Go 后端的监听地址和端口 |
| `DINO_POW_PORT` | 常驻服务回环端口，默认 `8787` |
| `DINO_LOADER_IP_RPM` | 每来源每分钟加载器次数，默认 `240` |
| `DINO_BUNDLE_IP_RPM` | 每来源每分钟资源请求数，默认 `240` |
| `DINO_BUNDLE_GEN_RPM` | 每代每分钟资源票据签发数，默认 `2400` |
| `DINO_BUNDLE_IP_ACTIVE` | 每来源未提交票据上限，默认 `64` |
| `DINO_BUNDLE_ACTIVE` | 全局未提交票据上限，默认 `8192` |
| `DINO_ROOT` | 可选。Java 和 Go 从仓库根目录以外运行时，指定仓库绝对路径 |
| `DINO_TRUSTED_PROXY` | 可选。唯一可信反代的直连 IP。仅信任它覆盖的 `X-Real-IP` 和 `X-Dino-Country` |
| `DINO_ADMIN_SECRET` | 管理后台单独使用的密钥，至少 32 字节 |
| `DINO_IMAGE_API_KEY` / `DINO_IMAGE_MODEL` | 可选。智谱图像生成凭据和模型名 |
| `DINO_GLYPHS` | 可选。覆盖内置五字形题库的位图 JSON 绝对路径，格式同 `shared/glyphs.json`，至少八个有效字符。自定义位图仍使用随机描边和扭曲 |

## 🌐 登记生产站点

在管理后台打开「应用管理」，给每个业务应用设置不同的 Site Key。同一个 Origin 可以托管多个应用。`origin` 使用业务页面地址的标准 Origin，`audience` 使用业务系统标识。首次保存后，将一次性显示的 `app_secret` 保存到相应业务后端的密钥存储。也可以从管理服务所在机器调用接口。

```sh
curl -fsS http://127.0.0.1:8090/sites \
  -H "Authorization: Bearer $DINO_ADMIN_SECRET" \
  -H 'Content-Type: application/json' \
  --data '{"site_key":"signup-web","origin":"https://example.com","audience":"accounts","purposes":["signup"],"allowed_modes":["text","icon"]}'
```

迁移已登记的应用时，先更新所有接收核销请求的后端并让同一实例使用更新后的 SQLite 表结构。点击该应用的「生成应用密钥」，并将返回的密钥配置到对应业务服务。其他旧应用可以独立迁移。更换密钥后，已经签发且仍有效的令牌由同一应用的新密钥核销。

## 🔄 升级至通信协议 v9

备份 SQLite 后停止旧实例，同步升级服务端、常驻服务、Widget 和业务核销客户端。确保每个站点已登记并持有独立应用密钥。旧协议包与旧版 Widget 代会被拒绝。所有进程使用同一数据库和部署密钥。启用流量前运行 `node web/generations.cjs "$DINO_DB" --once` 预构建首代，验证 `/load.js` 返回 200，并清理代理缓存。冷启动无可用代时加载器以 503 快速返回，后台继续单飞构建。


切换后让已打开的页面重新加载 Widget。旧会话和令牌需重新签发。数据库包含代际 ECDH 私钥和短期会话密钥。将数据库、WAL 和备份留在服务账户可访问的目录内，继续使用 HTTPS。

## 🗄️ 数据库结构与升级

五种后端共用 SQLite。数据库应位于本机磁盘，同一实例的后端、管理后台和换代进程使用同一个 `DINO_DB`。

| SQL 表 | 内容 |
| --- | --- |
| `configuration` | 单行运行配置。分钟数、限流阈值和开关使用有约束的整数列 |
| `challenges`、`hashwx_gates`、`tokens` | 有效期内的验证会话、工作量参数，以及一次性业务令牌 |
| `reputation` | 短期来源和设备信誉分 |
| `js_generations`、`js_chunks`、`js_build_lock`、`js_transport_keys_v8` | JS 代、分块、跨进程构建锁与代际私钥 |
| `limits`、`ip_regions`、`backgrounds` | 限流计数、地区查询队列和缓存、题图背景 |
| `captcha_sites`、`captcha_app_credentials`、`challenge_scope_v9`、`scoped_tokens_v9` | 应用策略、核销密钥摘要、挑战绑定和一次性令牌 |
| `request_load`、`challenge_timing`、`widget_limits` | 短窗负载、发题时间、资源请求和代际配额 |

首次安装可以直接启动服务，由后端建表。需要预先初始化时，从仓库根目录执行以下命令。使用 SQLite 3.37 或更新版本。

```sh
sqlite3 -bail "$DINO_DB" < shared/schema.sql
```

升级时先停止所有使用该数据库的进程。以 `/srv/dino/captcha.sqlite` 为例，先备份，再判断是否存在旧版的 `settings` 表。

```sh
export DINO_DB=/srv/dino/captcha.sqlite
sqlite3 -bail "$DINO_DB" ".backup '$DINO_DB.before-upgrade'"
sqlite3 -bail "$DINO_DB" "SELECT name FROM sqlite_schema WHERE type='table' AND name='settings';"
sqlite3 -bail "$DINO_DB" < shared/schema.sql
```

如果查询返回 `settings`，执行一次迁移。它在一个事务中复制旧配置、移除旧表并排队换代。遇到约束错误，保留备份并核对旧配置，再重试。

```sh
sqlite3 -bail "$DINO_DB" < shared/migrate-settings.sql
sqlite3 -bail "$DINO_DB" 'PRAGMA quick_check; SELECT * FROM runtime_policy;'
```

回滚时停止所有进程，恢复备份及与备份匹配的应用版本，再启动服务。升级和回滚都应先在测试数据库验证。

## 📥 加载器与资源证明

升级 WebAssembly 兼容工作量验证后，通过管理后台手动换代一次，使新加载器立即生效。正常自动换代也会启用新加载器。反向代理须向后端保留 `X-Dino-Pow` 请求头。

管理后台的「风控与题图」提供 SHA-256 兼容开关，默认开启。保存后即时影响资源下载和新验证会话。关闭后，无法运行 WebAssembly 的浏览器会看到「请更新浏览器」。

业务页引用 `/load.js`。旧 `/widget.js` 已停用。更新时将 `web/delivery.cjs` 与 `shared/schema.sql` 一同部署。首次启动会生成符合新格式的 JS 代。旧格式的分块 URL 返回 404。

反向代理应转发 `/widget-chunks/` 及 `X-Dino-Salt`、`X-Dino-Nonce`、`X-Dino-Format` 请求头。此路径使用 `Cache-Control: no-store`，CDN 不应缓存挑战或资源响应。加载器仍要公开下发，浏览器才能解题。业务 JS 在验证资源证明后发放。升级随机资源格式前，先同步更新后端和常驻服务再构建新代。

`/load.js` 在新一代构建期间继续提供仍有效的上一代。冷启动请求共享一个构建任务，各进程通过同一数据库租约协调。建议在切换流量前先执行一次预构建。

## ⚙️ HashWX 检查

部署时保留 `vendor/hashwx/hashwx.wasm` 和 `web/hashwx*.cjs`。Node.js 后端在服务进程内复用验证器。PHP、Python、Java 和 Go 需同时运行常驻服务。服务与后端共用同一 `DINO_DB` 和 `DINO_POW_PORT`，监听本机回环地址，默认端口为 8787。使用服务管理器启动并重启该进程。

```sh
DINO_DB=/var/lib/dino/captcha.sqlite DINO_POW_PORT=8787 DINO_SECRET="$DINO_SECRET" npm run pow
curl -fsS -D - https://captcha.example.com/hashwx.wasm -o /dev/null
```

验证或资源服务不可用时返回 HTTP 503。浏览器同源 WASM 响应类型为 `application/wasm`。

## ⏱️ 独立自动换代

在项目根目录启动长驻进程。它启动时立即检查，之后每 15 秒检查一次，可与任意语言后端配合。

```sh
export DINO_DB=/srv/dino/captcha.sqlite
npm run rotate
```

需要在启动后端前预先构建一代时，执行 `node web/generations.cjs --once`。它只在没有可用代或已达到换代条件时构建。后台的「立即换代」会登记一次换代请求并启动构建。切换时先完整生成脚本和所有分块，再提交数据库事务，同时保留仍在过渡期的旧代。

Linux 上可用以下 systemd 服务持久运行。把服务账号、路径及 Node.js 路径改成实际值。

```ini
[Unit]
Description=DinoWebCaptcha widget rotation

[Service]
User=dinocaptcha
WorkingDirectory=/opt/DinoWebCaptcha
Environment=DINO_DB=/srv/dino/captcha.sqlite
ExecStart=/usr/bin/node /opt/DinoWebCaptcha/web/generations.cjs --watch
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

保存为 `dinocaptcha-rotation.service` 后，用 `systemctl enable --now dinocaptcha-rotation` 启动。通过 `journalctl -u dinocaptcha-rotation` 查看构建异常。Windows 可用服务管理器运行同一 Node.js 命令，工作目录设为仓库根目录。

如果后台一直显示等待换代，检查后端、后台与换代进程是否指向同一数据库，Node.js 依赖是否已安装，服务账号是否能写数据库目录。构建失败时，请求仍可使用尚在有效期、且成功次数未达上限的当前代。

## 🐘 PHP-FPM

PHP 8.2+ 需启用 PDO SQLite 与 OpenSSL。用 FPM pool 的 `env[DINO_SECRET]`、`env[DINO_DB]` 或服务管理器注入配置，并让 Nginx 把四个路径交给各自的文件。下面的片段放进已有 HTTPS `server` 块，按实际路径调整。

```nginx
location ~ ^/(?:demo\.html|demo\.css|demo\.js|LICENSE)?$ {
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME /opt/dinocaptcha-oss/php/public/demo.php;
    fastcgi_pass unix:/run/php/php8.2-fpm.sock;
}

location ~ ^/api/(init|puzzle|verify|token)$ {
    client_max_body_size 16k;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME /opt/dinocaptcha-oss/php/public/api/$1.php;
    fastcgi_param HTTP_X_REAL_IP $remote_addr;
    fastcgi_param HTTP_X_DINO_COUNTRY "";
    fastcgi_param HTTP_AUTHORIZATION $http_authorization;
    fastcgi_pass unix:/run/php/php8.2-fpm.sock;
}

location = /hashwx.wasm {
    alias /opt/dinocaptcha-oss/vendor/hashwx/hashwx.wasm;
    default_type application/wasm;
}

location = /load.js {
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME /opt/dinocaptcha-oss/php/public/widget.php;
    fastcgi_param HTTP_X_REAL_IP $remote_addr;
    fastcgi_param HTTP_X_DINO_COUNTRY "";
    fastcgi_read_timeout 65s;
    fastcgi_pass unix:/run/php/php8.2-fpm.sock;
}
location ^~ /widget-chunks/ {
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME /opt/dinocaptcha-oss/php/public/widget-chunk.php;
    fastcgi_param HTTP_X_REAL_IP $remote_addr;
    fastcgi_param HTTP_X_DINO_COUNTRY "";
    fastcgi_pass unix:/run/php/php8.2-fpm.sock;
}
```

`php/router.php` 只用于本机内置服务器。线上由 Nginx 直接执行独立的端点文件。

PHP-FPM 通过回环 HTTP 调用常驻 Node.js 服务。PHP 不需要为题图、PoW 或构建开启 `proc_open`。

## 🛠️ Node.js、Python、Java 或 Go

Node.js 使用 `node node/server.mjs` 启动。Python 安装 `python/requirements.txt`，然后用生产 WSGI 服务器加载 `python/server.py` 的 `application`。例如 Gunicorn 可使用以下命令。

```sh
gunicorn --chdir python --bind 127.0.0.1:8082 --workers 2 server:application
```

Java 的可执行 JAR 由 Spring Boot Loader 启动，应用入口为 `dino.Server`。在仓库根目录运行 `mvn -f java/pom.xml package` 后执行 `java -Djava.awt.headless=true -jar java/target/dinocaptcha-9.8.0.jar`。Go 在 `go/` 内执行 `go build -o ../var/dino-go .`，再从仓库根目录启动该文件。默认端口分别为 8083 和 8084。示例把 `DINO_DB` 设为绝对路径，确保后端与管理服务指向同一个文件。

保持后端仅监听回环接口。为后端设置 `DINO_TRUSTED_PROXY=127.0.0.1`，并让代理覆盖同名请求头。示例使用 Node.js 的 8081 端口，Python 改为 8082。

```nginx
location ~ ^/api/(init|puzzle|verify|token)$ {
    client_max_body_size 16k;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Dino-Country "";
    proxy_set_header Host $host;
    proxy_pass http://127.0.0.1:8081;
}

location = /hashwx.wasm {
    proxy_pass http://127.0.0.1:8081;
}

location = /load.js {
    proxy_read_timeout 65s;
    proxy_pass http://127.0.0.1:8081;
}
location ^~ /widget-chunks/ {
    proxy_pass http://127.0.0.1:8081;
}
```

## 🎛️ 管理后台

可设置固定 3、4、5 块或随机 3–5 块，并分别配置分块自守护和函数式字符串调用转换。两项混淆默认开启。设置保存后触发换代，已下发的旧代仍按过渡规则处理。

在仓库根目录设置与后端相同的 `DINO_DB`。生成独立的 `DINO_ADMIN_SECRET`，运行 `npm run admin`，然后在本机浏览器打开 `http://127.0.0.1:8090/` 并输入密钥。管理服务只监听回环，远程操作可用 SSH 端口转发。

- 换代默认每 60 分钟或每代成功验证 500 次，满 50 分钟即可下发新代。换代时旧代至少留 10 分钟，并按配置增加旧代初始化的限流权重。
- 混淆默认使用原版档，轻量档会关闭控制流平坦化。保存混淆变更后会排队换代。运行中的换代进程会自动处理，也可以点击「立即换代」。页面显示当前代、成功次数、计划换代时间和构建状态。
- 「风控与题图」中的行为风控可设为关闭、仅观察或自适应，默认自适应。仅观察允许学习和累计统计，保持验证放行策略。后台可查看基线生效组数、样本数，以及最近七天的评估、风险信号和换题数。升级现有实例时同步更新 `shared/behavior-*.sql`，重启后端和常驻服务，并手动换代下发新版 Widget。
- 「周期和混淆」可分别选择混淆档位和控制流平坦化比例。选择「跟随混淆档位」沿用预设，0 关闭，5%–20% 用于下一代分块和加载器。
- 轨迹基线按站点和题型分别学习，至少需要 32 次符合学习条件的鼠标验证。新实例和升级实例都从新通过的验证开始学习。每组基线在最后一次入样后保留 48 小时，按设备和来源限量取样。服务端只保存每组的聚合统计，后台可查看预热进度并导出 `.modal`。
- 「行为模型」支持导入版本 1 或 2 的 `.modal` 文件。应用须预先登记，导入只覆盖文件中声明的分组。冻结期间暂停学习并保留当前基线及有效期，恢复后继续更新。控制台概述使用 UTC 自然日。
- 服务端在初始化时拒绝报告 WebDriver 或缺少 2D Canvas 的浏览器。存储和 Worker 同时不可用只增加限流权重。WebAssembly 兼容仍由独立开关控制。
- 上传背景支持 PNG 和 JPEG。后台把图片裁成统一比例，滑块、曲线、文字点选和图标点选随机选用。已上传背景支持带登录校验的预览。题图调色强度可设为 0–6 级，0 为关闭。背景和拼图块使用相同的色彩参数，图像位置和透明度保持原样。
- 图像生成可在任务中输入智谱 API Key，也可通过服务端环境变量提供。页面输入的 Key 只用于当次请求。
- 中国大陆外使用单独的每分钟阈值。可信反代可由 GeoIP 填写 ISO 两字母地区码 `X-Dino-Country`，并且必须覆盖客户端来头。仅 `CN` 计为中国大陆，香港、澳门和台湾使用大陆外规则。地区未知时按通用阈值处理。
- IPNet 默认关闭。开启后需保持管理服务运行，验题请求只写入本地队列。免费档仅限非商用，每个出口 IP 每分钟 100 次。本服务使用共享 SQLite 限额，后台每分钟最多 20 次，同一 IP 缓存去重。HTTP 429 尊重 `Retry-After`，最少冷却 5 分钟，HTTP 403 冷却至少一小时。多个实例共用同一出口时应共用同一后台和数据库，或分别分配出口额度。 [IPNet 文档](https://ipnet.coffee/api) · [使用条款](https://ipnet.coffee/api/terms)

## 💻 Windows 的 D 盘安装

将 JDK 21、Maven 和 Go 的官方 ZIP 解压到 `D:\DevTools`。添加各自的 `bin` 到用户 PATH，设置 `JAVA_HOME` 为 JDK 根目录。Maven 可用 `MAVEN_OPTS=-Dmaven.repo.local=D:/DevTools/maven-repository`，Go 可用 `GOCACHE=D:\DevTools\go-cache` 和 `GOMODCACHE=D:\DevTools\go-modules`。重开终端后运行 `java -version`、`mvn -v` 和 `go version` 确认。 [OpenJDK](https://learn.microsoft.com/en-us/java/openjdk/download) · [Maven](https://maven.apache.org/download.cgi) · [Go](https://go.dev/dl/)

## 🔑 在业务后端核销

下面以 Python 后端为例。把 `url` 设为你自己的后端地址。请求只发给受信任部署，密钥由业务服务器从环境变量读取。

```python
import base64
import hashlib
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def redeem(url, token):
    secret = os.environ["DINO_APP_SECRET"]
    key = hashlib.sha256(("dino-token-v1|" + secret).encode()).digest()
    aead = AESGCM(key)
    nonce = os.urandom(12)
    iv = base64.b64encode(nonce).decode()
    claims = {"site_key": "signup-web", "origin": "https://example.com", "audience": "accounts", "purpose": "signup"}
    cipher = aead.encrypt(nonce, json.dumps({"token": token, **claims}).encode(), b"dino-v9|token|request||")
    packet = {"v": 9, "iv": iv, "data": base64.b64encode(cipher).decode()}
    req = Request(url.rstrip("/") + "/api/token", data=json.dumps(packet).encode(), headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + secret,
    })
    try:
        with urlopen(req, timeout=5) as response:
            envelope = json.load(response)
    except HTTPError:
        return False
    plaintext = aead.decrypt(base64.b64decode(envelope["iv"]), base64.b64decode(envelope["data"]),
                             ("dino-v9|token|response||" + iv).encode())
    return json.loads(plaintext).get("valid") is True
```

业务逻辑应在收到 `true` 后继续。遇到网络异常时终止当前操作并重新验证。

## ✅ 验证与发布

```sh
npm ci
npm run build
node tests/widget-build.cjs
python -m pip install -r python/requirements.txt
python tests/contract.py php
python tests/contract.py node
python tests/contract.py python
mvn -f java/pom.xml package
python tests/contract.py java
mkdir -p var
(cd go && go build -o ../var/dino-go .)
python tests/contract.py go
```

契约测试使用临时 SQLite 数据库。发布前检查 `git status --short`，在 GitHub 打开仓库后确认 Actions 成功。

部署时保留 `shared/slider-masks.json`、`shared/icon-glyphs.png` 和文字字形资源。图标图集包含从 [Simple Icons 15.0.0](https://github.com/simple-icons/simple-icons/tree/15.0.0/icons) 取得的图标和项目自有图形，源文件为 `shared/icon-glyphs.svg`。

两版同机部署时，向开源 Node 服务和常驻服务设置 `DINO_DEMO_BACKGROUND_DIR`，指向闭源版 `prepic_dir` 的绝对路径，并授予只读权限。开源演示的图标点选默认使用该目录下的 `shape-landscape`，也可用 `DINO_DEMO_ICON_BACKGROUND_DIR` 指定闭源版 `prepic_shape_dir`。仅登记为演示的应用使用共享素材，其他应用继续使用开源后台题图库。
