# tls-checker
**本程序由 Codex 独立开发完成。**

tls-checker 用于检查单个 HTTPS 站点的 TLS 配置，功能和界面参考了 [AceSheep 博客](https://blog.acesheep.com/p/xray-reality-protocol/) 中的命令和截图。请在有权测试的站点上使用。

[Windows](#windows) · [Unix](#unix) · [Python](#python) · [运行截图](#运行截图) · [命令行参考](#命令行参考)

## v1.1.0 更新

新增 `TLS 1.3 + X25519` 和 `Negotiated group`。要确认两项能否同时使用，请直接看组合行。前两项各自通过，可能来自两次不同的握手。

已有八个检查名称、命令行入口和退出码保持不变。读取 JSON 时请按名称获取字段，避免依赖条目顺序或总数。仅当 `checks["TLS 1.3 + X25519"]["level"]` 为 `ok` 时，才确认同一次握手成功协商了该组合。

## 获取项目

[下载 ZIP](https://github.com/janusdjg/tls-checker/archive/refs/heads/main.zip) 并解压，进入包含 `tls-checker.py` 的目录。使用 Git 的读者也可以直接克隆项目。

~~~sh
git clone https://github.com/janusdjg/tls-checker.git
cd tls-checker
~~~

**选择下面一种运行方式即可。** 三种方式都需要 Python 3.9 或更高版本，以及支持 X25519 的 OpenSSL 1.1.1 或更高版本。推荐使用 OpenSSL 3.x，无需安装第三方 Python 包。两个启动脚本都依赖同目录的 `tls-checker.py`。

## Windows

**在 PowerShell 中运行 `tls-checker.cmd`。** 确认 `python --version` 能显示版本。程序优先使用 PATH 中的 OpenSSL，也会查找默认安装位置的 Git for Windows 自带的 OpenSSL。

~~~powershell
.\tls-checker.cmd example.com:443
~~~

需要将结果保存为 JSON 时，在 PowerShell 中执行以下命令。

~~~powershell
.\tls-checker.cmd example.com --json | Set-Content -Encoding utf8 report.json
~~~

## Unix

**在 Linux 或树莓派终端中运行 `./tls-checker`。** 启动脚本使用 `python3`。在 Debian、Ubuntu 或 Raspberry Pi OS 上，如果缺少依赖，可执行以下命令。

~~~sh
sudo apt update
sudo apt install python3 openssl ca-certificates
~~~

从 ZIP 解压后，如果脚本没有执行权限，先运行 `chmod +x tls-checker`。

~~~sh
./tls-checker example.com:443
~~~

将超时设为 10 秒并关闭彩色输出。

~~~sh
./tls-checker example.com --timeout 10 --no-color
~~~

## Python

**直接用解释器运行 `tls-checker.py`。** 适合使用虚拟环境、指定解释器或没有脚本执行权限的场景。以下示例使用 `python`，如果系统提供的命令是 `python3`，请替换命令开头的 `python`。

~~~sh
python tls-checker.py example.com:443
python tls-checker.py example.com --json
~~~

检查使用内部证书的本地服务时，可指定受信任的 CA 文件。

~~~sh
python tls-checker.py localhost:8443 --cafile ./ca.pem
~~~

## 运行截图

![树莓派上运行 tls-checker v1.1.0，依次检查 dh2048.badssl.com、tls-v1-2.badssl.com 和 www.microsoft.com](docs/images/tls-checker.png)

在这次测试中，前两个 BadSSL 站点的组合检查分别遇到超时和握手拒绝，均未确认支持 `TLS 1.3 + X25519`。第三个站点 `www.microsoft.com` 首次握手协商到混合组 `X25519MLKEM768`，随后通过了独立 X25519 与 TLS 1.3 的组合验证。

## 命令行参考

~~~text
tls-checker [-h] [--version] [--timeout SECONDS] [--cafile FILE] [--json] [--no-color] hostname[:port]
~~~

| 参数 | 含义 |
| --- | --- |
| `hostname[:port]` | 必填。单个域名，端口默认 443，范围 1–65535。国际化域名会转换为 IDNA。请省略协议、路径和查询参数。 |
| `--timeout SECONDS` | 1–120 的整数，默认 8。针对每次 OpenSSL 调用和 Python 套接字操作。DNS 解析另计，整个命令可能运行更久。 |
| `--cafile FILE` | 用指定的 PEM 文件验证证书链，适用于自建 CA。只传入可信的根证书或证书包，无需私钥。 |
| `--json` | 输出结构化 JSON，适合脚本读取。 |
| `--no-color` | 禁用 ANSI 颜色。设置环境变量 `NO_COLOR` 或重定向输出也会关闭颜色。 |
| `--version` | 显示程序版本并退出。 |
| `-h`、`--help` | 打印帮助并退出。 |

工具只选用系统解析的第一个地址。默认握手和证书验证各使用一次连接，必要时增加最多三次限定条件的复测。证书验证通过后会向同一地址发送一次 `HEAD /`。不跟随重定向，不扫描地址段。

### 在脚本中读取结果

JSON 顶层包括 `target`、`ip`、`protocol` 和 `checks`。每项检查包含稳定的级别 `level` 和便于人阅读的文本 `detail`。以下 PowerShell 示例读取 OCSP 检查结果。

~~~powershell
$report = .\tls-checker.cmd example.com --json
$code = $LASTEXITCODE
if ($code -in 0, 1) {
    ($report | ConvertFrom-Json).checks.'OCSP Stapling support'
}
~~~

| 退出码 | 含义 | 输出位置 |
| --- | --- | --- |
| 0 | 完成检查，证书验证通过。其他检查仍可能告警。帮助命令也返回 0。 | 标准输出 |
| 1 | 完成检查，证书无效或未能确认。 | 标准输出 |
| 2 | 参数错误、解析失败、主握手超时或依赖异常等。 | 标准错误。开启 JSON 后运行时错误使用 `{"error":"..."}`，命令行语法错误仍由 argparse 输出文本。 |

## 如何解读

- 证书由 Python 使用系统信任库或指定 PEM 文件验证证书链、有效期和主机名。证书验证独立使用 HTTP/1.1 的 TLS 连接，服务器可能按 ALPN 或客户端选择不同证书。
- `protocol` 和 `Negotiated group` 记录首次 OpenSSL 握手的实际协议和密钥交换组。复测不会覆盖它们。HTTP/2 依据首次握手的 ALPN 判断，不发送完整的 HTTP/2 请求。
- `TLS 1.3 support` 在首次握手未选用 TLS 1.3 时，会限定 TLS 1.3 复测。收到明确的协议版本拒绝才标为不支持。
- `X25519 support` 表示有一次握手使用了独立 X25519。混合组 `X25519MLKEM768` 不计入成功。必要时会用 TLS 1.2 单独复核。
- `TLS 1.3 + X25519` 只认可一次成功握手同时满足两个条件。已有充分证据时复用结果，否则在 TLS 1.3 仍可能可用时限定版本和组复测。
- OCSP 只报告本次握手收到的装订响应和其中声明的状态。未验证 OCSP 签名、证书对应关系和时效。未收到响应不能代表所有节点。证书验证通过也不保证未吊销。
- CDN 根据经证书验证的 HEAD / 响应头判断，不跟随重定向。Cloudflare 参考 CF-Ray、Server，Amazon CloudFront 参考 X-Amz-Cf-* 等，Fastly 参考 Fastly 专用头等。响应头可能被移除或伪造。Not detected 表示未发现特征，Unknown 表示无法判断。测试不会访问额外的供应商诊断路径。
- 彩色标记和 JSON 的 level 分别为 ok、warn、bad、unknown。单项结果只适用于本次连接。

### 复测结果与异常

| 级别 | 在版本和曲线检查中的含义 |
| --- | --- |
| `ok` | 从成功握手中观察到了所需的版本或密钥交换组。 |
| `bad` | 对端明确拒绝限定的 TLS 1.3 版本，该版本下的组合也无法成立。 |
| `warn` | 握手遭到拒绝，具体原因不明确。不可据此断言某条曲线不受支持。 |
| `unknown` | 超时、网络错误、本地 OpenSSL 参数不可用、输出无法识别，或不同握手证据不一致。 |

首次握手失败时命令以 2 退出。错误信息中会提示原因，例如 `[timeout]`、`[network]`、`[local_openssl]` 或 `[handshake]`。仅复测失败时保留其他已取得的结果，查看对应行的 `detail` 即可。

## 离线自测

在 Windows 上运行 `python test_local.py`，在 Unix 上运行 `python3 test_local.py`。仅在本机回环接口临时启动 HTTPS 服务，生成一次性证书并自动清理。测试覆盖 TLS 1.2、TLS 1.3、ALPN、X25519、可信和不可信证书、模拟 CDN 响应头及 OCSP 文本解析。测试中的 Cloudflare 标记来自模拟响应头。

自测会启动以下四种本地服务。表中的“未确认”表示受限握手没有提供成功证据。

| 服务配置 | TLS 1.3 | 独立 X25519 | TLS 1.3 + X25519 |
| --- | --- | --- | --- |
| TLS 1.3 / X25519 | 通过 | 通过 | 通过 |
| TLS 1.3 / P-256 | 通过 | 未确认 | 未确认 |
| TLS 1.2 / X25519 | 不支持 | 通过 | 不支持 |
| TLS 1.2 / P-256 | 不支持 | 未确认 | 不支持 |

另有模拟测试覆盖跨版本误判、混合组识别、超时和 OpenSSL 错误。例如仅 TLS 1.2 允许 X25519、TLS 1.3 只接受 P-256 时，两项独立检查可同时通过，组合必须保持未确认。

## 常见问题

| 现象 | 建议 |
| --- | --- |
| 找不到 Python 或 OpenSSL | 检查 `python --version` 或 `python3 --version`，再运行 `openssl version`。Windows 如使用自定义 Git 安装路径，请把包含 openssl.exe 的目录加入 PATH 后重新打开终端。 |
| 提示 Invalid port 或 Expected a DNS hostname | 使用 `example.com:443` 格式，去掉 https:// 和尾部斜杠。 |
| 证书验证失败 | 核对域名、系统时间、根证书库和服务器中间证书链。内部站点可通过 `--cafile` 指定可信 CA。 |
| TLS 握手失败或超时 | 核对端口是否提供 TLS，并确认输出中的首选 IPv4 或 IPv6 地址可达。必要时增大超时参数。 |
| 看不到 OCSP 或 CDN 结果 | 服务器可能未装订响应，或 HEAD 请求未返回可识别的头。证书验证失败时会跳过 HTTP 请求。 |
| 两台机器结果不同 | 先比较 JSON 中的 ip 字段，再比较系统信任库和 OpenSSL 版本。CDN 可能分配不同节点。 |

更新时在干净的 Git 工作目录运行 `git pull --ff-only`，再执行离线自测。使用 ZIP 时请将整套文件解压到新目录。程序不注册系统服务，不需要常驻进程。
