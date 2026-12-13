# Zack-Vulscan v2

语言：**中文** | [English](README.md)

**面向授权安全测试的指纹驱动 Web 漏洞扫描器。**

Zack-Vulscan 会对目标进行存活探测与指纹识别，根据识别结果筛选相关的 [Nuclei](https://github.com/projectdiscovery/nuclei) 模板，并生成漏洞报告和资产报告。它不会把所有模板盲目打向每个目标，而是为每个资产构建有针对性的模板集合——请求更少、扫描更快、噪声更低。

[![Go](https://img.shields.io/badge/Go-1.25.9%2B-00ADD8?logo=go&logoColor=white)](#从源码构建) [![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](LICENSE) [![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey.svg)](#环境要求与下载) [![Nuclei](https://img.shields.io/badge/Nuclei-3.11.1-orange.svg)](https://github.com/projectdiscovery/nuclei)

## 概览

| 项目 | 说明 |
|------|------|
| 扫描流程 | 存活与指纹识别 → 模板匹配 → Nuclei 扫描 → 报告生成 |
| 指纹库 | 约 15,500 个指纹 / 20,900 条规则，覆盖响应正文、响应头、标题、Server、favicon 哈希、TLS 证书和状态码 |
| 模板库 | 约 11,500 个可执行的 HTTP、SSL 和 JavaScript 模板，随包提供 Nuclei 3.11.1 |
| 目标格式 | URL、域名、IP、host:port 和可选路径；自动探测 HTTP 和 HTTPS |
| OOB 检测 | 默认启用 Interactsh；使用 `-ni` 关闭 |
| 报告 | HTML 漏洞报告、XLSX 资产报告和 `log.txt` |
| 运行环境 | 静态可执行文件，无外部运行时依赖 |
| 界面语言 | 命令行、日志和报告均为英文 |

## 核心功能

- **指纹优先筛选** — 每个资产只调度与识别技术相关的模板。
- **OOB 与稳健执行** — 支持 Interactsh 检测盲漏洞；每个资产独立启动 Nuclei 进程并保留部分结果。
- **实用报告** — 自包含 HTML 报告包含原始请求/响应，另有 XLSX 资产清单和带时间戳的日志。
- **适用场景** — 自签名 HTTPS 可正常扫描，支持 HTTP 和 SOCKS5 代理。

## 环境要求与下载

预编译压缩包发布在 GitHub Releases 页面：

| 平台 | 架构 | 压缩包 |
|------|------|--------|
| Linux | amd64 | `zack-vulscan-v2-linux-amd64.zip` |
| Windows | amd64 | `zack-vulscan-v2-windows-amd64.zip` |
| macOS | Apple Silicon (arm64) | `zack-vulscan-v2-macos-arm64.zip` |

无需安装运行时依赖。从源码构建需要 Go 1.25.9 或更高版本。

每个压缩包只包含扫描所需的运行时文件。开源许可证和第三方声明保留在本仓库中。

## 快速开始

各平台的目录结构一致：

```text
zack-vulscan-v2-linux-amd64/
├── zack-vulscan
├── config/
├── nuclei-templates/
└── bin/
    └── nuclei_3.11.1_linux_amd64
```

请在解压后的目录中运行扫描器。配置文件相对于当前工作目录解析，Nuclei 和模板库相对于可执行文件目录解析。

### Linux

```bash
unzip zack-vulscan-v2-linux-amd64.zip
cd zack-vulscan-v2-linux-amd64
chmod +x zack-vulscan bin/nuclei_3.11.1_linux_amd64
./zack-vulscan -u http://example.com
```

### Windows

```powershell
Expand-Archive .\zack-vulscan-v2-windows-amd64.zip -DestinationPath .
cd .\zack-vulscan-v2-windows-amd64
.\zack-vulscan.exe -u http://example.com
```

### macOS

```bash
unzip zack-vulscan-v2-macos-arm64.zip
cd zack-vulscan-v2-macos-arm64
./zack-vulscan -u http://example.com
```

macOS 二进制未签名。如果被 Gatekeeper 拦截，可在**系统设置 → 隐私与安全性**中允许运行，或在核对压缩包校验值后执行 `xattr -dr com.apple.quarantine .`。

## 使用方法

```text
zack-vulscan [选项]
```

| 选项 | 说明 | 默认值 |
|------|------|--------|
| `-u <target>` | 扫描单个 URL、IP 或域名 | — |
| `-f <file>` | 从文件读取目标，每行一个（忽略 `#` 注释和空行） | — |
| `-t <int>` | 存活检测与指纹识别的并发数（Phase 3 固定 5 个资产并发） | `20` |
| `-timeout <int>` | HTTP 探测与 Nuclei 请求的超时时间（秒） | `5` |
| `-o <dir>` | 报告和日志输出目录 | `./output` |
| `-proxy <url>` | 所有扫描阶段使用的代理，支持 HTTP 和 SOCKS5 | — |
| `-rate <int>` | Nuclei 发包速率限制（请求/秒），`0` 表示不限速 | `100` |
| `-severity <list>` | 逗号分隔的危害等级过滤：`critical,high,medium,low,info` | 全部 |
| `-ni` | 禁用 OOB（Interactsh）检测 | 启用 |
| `-h`、`-help` | 显示帮助并退出 | — |

### 示例

```bash
# 扫描单个目标
./zack-vulscan -u https://example.com

# 批量扫描，提高并发并指定输出目录
./zack-vulscan -f targets.txt -t 50 -o ./results

# 仅报告严重和高危漏洞
./zack-vulscan -f targets.txt -severity critical,high

# 在隔离环境中禁用 OOB 检测
./zack-vulscan -u https://example.com -ni
```

### 支持的目标格式

```text
example.com
example.com:8443
https://example.com/app/
203.0.113.10
203.0.113.10:8080
```

协议可省略。省略时会同时探测 HTTP 和 HTTPS，并对存活结果按规范化 URL 去重。

![image-20261213160127881](./assets/image-20261213160127881.png)

## 工作原理

1. **存活探测与指纹识别** — 探测 HTTP/HTTPS，收集 favicon、TLS、标题和响应头数据，并执行预编译指纹规则。
2. **筛选模板** — 按字段权重、IDF 和产品锚点评分指纹与模板元数据，应用等级过滤和限额；无匹配时使用兜底列表。
3. **执行 Nuclei** — 每个资产一个进程，最多 5 个资产并发；合并同一模板和资产的重复结果。
4. **生成报告** — 写入 HTML 报告、XLSX 资产报告和 `log.txt`。

## 输出文件

```text
output/
├── Zack-Vulscan-<timestamp>-Vulnerability-Report.html
├── Zack-Vulscan-<timestamp>-Asset-Report.xlsx
└── log.txt
```

HTML 报告为自包含文件，包含每个漏洞的原始请求和响应。XLSX 报告列出存活资产、识别到的指纹和 TLS 信息。`log.txt` 记录扫描诊断信息。

![image-20261213161002614](./assets/image-20261213161002614.png)

## 配置说明

| 路径 | 用途 |
|------|------|
| `config/finger.yaml` | 指纹库（名称 → 规则列表） |
| `config/blackfinger.txt` | 模板匹配阶段屏蔽的宽泛关键词 |
| `config/generic-pocs.txt` | 无指纹匹配资产使用的兜底模板 ID |
| `config/generic-ssl-pocs.txt` | `https://` 资产额外使用的兜底模板 ID |
| `nuclei-templates/` | 精简后的 Nuclei 模板库（`http/`、`ssl/`、`javascript/`、`helpers/`） |
| `bin/nuclei_*` | 随包分发的 Nuclei 可执行文件 |

`config/` 从当前工作目录加载，`nuclei-templates/` 和 `bin/` 从可执行文件所在目录解析。请保持压缩包目录结构完整，并在解压目录中运行扫描器。

## 从源码构建

需要 Go 1.25.9 或更高版本。

仓库在 `bin/` 中以各平台 ZIP 包的形式保存 Nuclei 二进制。从源码运行前，请先解压对应平台的压缩包：

```bash
unzip bin/nuclei_3.11.1_linux_amd64.zip -d bin/
# macOS:  unzip bin/nuclei_3.11.1_macOS_arm64.zip -d bin/
# Windows: Expand-Archive .\bin\nuclei_3.11.1_windows_amd64.zip -DestinationPath .\bin
```

```bash
go build -trimpath -ldflags="-s -w" -o zack-vulscan .
./zack-vulscan -h
```

发布构建请设置 `CGO_ENABLED=0` 和目标 `GOOS`/`GOARCH`。编译出的可执行文件必须与 `bin/` 和 `nuclei-templates/` 位于同一目录；请在项目目录中运行，以便找到 `config/`。

## 开源协议

Copyright (C) 2026 ZackSecurity。

Zack-Vulscan 是自由软件，采用 **GNU General Public License v3.0 or later**（`GPL-3.0-or-later`）发布。完整协议文本见 [LICENSE](LICENSE)。

第三方组件仍受其各自许可证约束：ProjectDiscovery Nuclei 和 nuclei-templates（MIT）、Go 标准库（BSD-3-Clause）、excelize 及其 Go 依赖（BSD-3-Clause、Apache-2.0、MIT）。详情见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和 [THIRD_PARTY_LICENSES/](THIRD_PARTY_LICENSES/)。

发布压缩包仅包含运行时文件；许可证和声明文件保留在本仓库中。

## 免责声明

请仅对您拥有或已获得明确书面授权的系统使用 Zack-Vulscan。未经授权的扫描可能违反法律和合同约定。部分模板具有侵入性，并可能触发外部回调；在不允许对外交互的环境中，请使用 `-ni` 关闭 OOB 检测。您需对自己的使用方式负责。
