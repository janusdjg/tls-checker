# tls-checker

按 [AceSheep 博客](https://blog.acesheep.com/p/xray-reality-protocol/) 中的命令和截图独立实现。用于检查单个 HTTPS 站点的 TLS 配置。请在有权测试的站点上使用。

## 获取项目

从 GitHub 下载 ZIP 后解压，或使用有仓库读取权限的账户克隆。首次运行可先执行文末的离线测试。

~~~sh
git clone https://github.com/janusdjg/tls-checker.git
cd tls-checker
~~~

项目入口包括 Linux 的 `tls-checker`、Windows 的 `tls-checker.cmd` 及两者共用的 `tls-checker.py`。使用启动脚本时请保留同目录的 Python 文件。无需管理员权限。

## 安装与运行

需要 Python 3.9 以上和带 X25519 的 OpenSSL 1.1.1 以上，推荐使用受支持的 OpenSSL 3.x。无需 pip 包。先解压，再进入 tls-checker 目录。

Windows PowerShell 下需要 python 命令。OpenSSL 可放入 PATH，也可使用默认安装位置的 Git for Windows 自带的版本。

~~~powershell
.\tls-checker.cmd example.com:443
python tls-checker.py example.com --json
~~~

Linux 和树莓派可用以下命令。Debian、Ubuntu、Raspberry Pi OS 如果缺少依赖，可先执行 `sudo apt update` 和 `sudo apt install python3 openssl ca-certificates`。如果解压后缺少执行权限，先运行 `chmod +x tls-checker`。

~~~sh
./tls-checker example.com:443
python3 tls-checker.py example.com --timeout 10 --no-color
python3 tls-checker.py localhost:8443 --cafile ./ca.pem
~~~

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

### 示例输出

以下为本地模拟服务的示例。端口由操作系统分配，测试服务主动设置了模拟响应头。

~~~text
--- Checking localhost:5216 ---  127.0.0.1
Certificate valid:        ✓ Valid
TLS 1.3 support:          ✓ Supported
X25519 support:           ✓ Supported
OCSP Stapling support:    ! No response sent
HTTP/2 (H2) support:      ✓ Supported
Cloudflare CDN:           ! Detected (headers)
Amazon CDN:               ? Not detected
Fastly CDN:               ? Not detected
----------------------------------------------------------
~~~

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

运行 python test_local.py（Linux 用 python3）。仅在本机回环接口临时启动 HTTPS 服务，生成一次性证书并自动清理。测试覆盖 TLS 1.2、TLS 1.3、ALPN、X25519、可信和不可信证书、模拟 CDN 响应头及 OCSP 文本解析。测试中的 Cloudflare 标记来自模拟响应头。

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
