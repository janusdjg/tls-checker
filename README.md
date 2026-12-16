# tls-checker

按 [AceSheep 博客](https://blog.acesheep.com/p/xray-reality-protocol/) 中的命令和截图独立实现。用于检查单个 HTTPS 站点的 TLS 配置。请在有权测试的站点上使用。

[Windows](#windows) · [Unix](#unix) · [Python](#python) · [运行截图](#运行截图) · [命令行参考](#命令行参考)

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

![树莓派终端中依次检查 www.nvidia.cn、www.nvidia.com 和 www.microsoft.com 的 TLS、OCSP、HTTP/2 与 CDN 结果](docs/images/tls-checker.png)

图中第一个站点在本次握手中没有返回 OCSP 响应，后两个站点返回了状态为 `good` 的响应。`unverified` 表示程序没有验证这两份响应的签名。实际结果可能随时间和接入节点变化。

## 命令行参考

~~~text
tls-checker [-h] [--timeout SECONDS] [--cafile FILE] [--json] [--no-color] hostname[:port]
~~~

| 参数 | 含义 |
| --- | --- |
| `hostname[:port]` | 必填。单个域名，端口默认 443，范围 1–65535。国际化域名会转换为 IDNA。请省略协议、路径和查询参数。 |
| `--timeout SECONDS` | 1–120 的整数，默认 8。针对每次 OpenSSL 调用和 Python 套接字操作。DNS 解析另计，整个命令可能运行更久。 |
| `--cafile FILE` | 用指定的 PEM 文件验证证书链，适用于自建 CA。只传入可信的根证书或证书包，无需私钥。 |
| `--json` | 输出结构化 JSON，适合脚本读取。 |
| `--no-color` | 禁用 ANSI 颜色。设置环境变量 `NO_COLOR` 或重定向输出也会关闭颜色。 |
| `-h`、`--help` | 打印帮助并退出。 |

工具只选用系统解析的第一个地址。通常建立两次 TLS 连接，必要时增加一次 X25519 复测。证书验证通过后会向同一地址发送一次 `HEAD /`。不跟随重定向，不扫描地址段。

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
- TLS 版本和 HTTP/2 按 OpenSSL 实际协商结果显示，h2 表示 ALPN 已协商，不验证完整 HTTP/2 请求。
- 若第一次没协商到独立 X25519，会另做一次仅提供 X25519 的握手。混合组 X25519MLKEM768 本身不足以证明支持独立 X25519。
- OCSP 只报告本次握手收到的装订响应和其中声明的状态。未验证 OCSP 签名、证书对应关系和时效。未收到响应不能代表所有节点。证书验证通过也不保证未吊销。
- CDN 根据经证书验证的 HEAD / 响应头判断，不跟随重定向。Cloudflare 参考 CF-Ray、Server，Amazon CloudFront 参考 X-Amz-Cf-* 等，Fastly 参考 Fastly 专用头等。响应头可能被移除或伪造。Not detected 表示未发现特征，Unknown 表示无法判断。测试不会访问额外的供应商诊断路径。
- 彩色标记和 JSON 的 level 分别为 ok、warn、bad、unknown。单项结果只适用于本次连接。

## 离线自测

在 Windows 上运行 `python test_local.py`，在 Unix 上运行 `python3 test_local.py`。仅在本机回环接口临时启动 HTTPS 服务，生成一次性证书并自动清理。测试覆盖 TLS 1.2、TLS 1.3、ALPN、X25519、可信和不可信证书、模拟 CDN 响应头及 OCSP 文本解析。测试中的 Cloudflare 标记来自模拟响应头。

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
