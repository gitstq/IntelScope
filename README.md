<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License">
  <img src="https://img.shields.io/badge/Dependencies-Zero-success.svg" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/Platform-Cross%20Platform-informational.svg" alt="Cross Platform">
</p>

<h1 align="center">🔍 IntelScope</h1>

<p align="center">
  <strong>轻量级终端 OSINT 情报聚合与可视化 CLI 引擎</strong><br>
  <em>Pure Python · Zero Dependencies · Modular Registry Architecture</em>
</p>

<p align="center">
  <a href="#简体中文">简体中文</a> ·
  <a href="#繁體中文">繁體中文</a> ·
  <a href="#english">English</a>
</p>

---

## 简体中文

### 🎉 项目介绍

**IntelScope** 是一款专为安全研究人员、渗透测试工程师和威胁情报分析师打造的 **轻量级终端 OSINT（开源情报）聚合与可视化 CLI 引擎**。

它完全基于 **纯 Python 3.8+** 构建，**零外部依赖**，开箱即用。无论你是在受限的网络环境中进行快速侦察，还是在终端中构建自动化情报流水线，IntelScope 都能为你提供强大而灵活的支持。

> 💡 **核心理念**：让 OSINT 情报采集与分析像呼吸一样自然 —— 简单、高效、优雅。

---

### ✨ 核心特性

#### 🔎 七大情报采集器

| 采集器 | 说明 | 示例目标 |
|--------|------|----------|
| **DNS 采集器** | 解析域名 DNS 记录（A/AAAA/MX/TXT/NS/CNAME/SOA） | `example.com` |
| **IP 采集器** | 查询 IP 地址地理位置、ASN、反向解析等信息 | `8.8.8.8` |
| **域名采集器** | 获取域名 WHOIS 信息、注册详情、名称服务器 | `example.com` |
| **URL 采集器** | 分析 URL 结构、提取参数、检测安全特征 | `https://example.com/path?q=test` |
| **哈希采集器** | 识别哈希类型、查询已知恶意哈希数据库 | `5d41402abc4b2a76b9719d911017c592` |
| **邮箱采集器** | 查询邮箱关联域名、泄露记录、社交账号 | `user@example.com` |
| **社交媒体采集器** | 检索社交媒体账号公开信息与关联数据 | `@username` |

#### 🧠 四大分析引擎

- **🔗 关联分析** —— 自动发现情报实体之间的隐藏关联，构建知识图谱
- **📅 时间线分析** —— 按时间维度梳理事件脉络，还原攻击链路
- **⚠️ 风险评估** —— 基于多维度指标对目标进行综合风险评级
- **📊 摘要统计** —— 汇总关键指标，生成结构化情报摘要

#### 📤 四种导出格式

- **JSON** —— 结构化数据，便于程序化处理与 API 集成
- **HTML** —— 交互式可视化报告，可直接在浏览器中查看
- **Markdown** —— 轻量级文档格式，适合归档与分享
- **CSV** —— 表格数据，方便导入 Excel 或其他分析工具

#### 🎛️ TUI 交互式仪表板

内置终端 UI 仪表板，实时展示情报数据，支持键盘导航与交互操作，无需离开终端即可完成全流程分析。

#### 🎯 智能目标识别

自动识别输入目标的类型（IP / 域名 / URL / 哈希 / 邮箱 / 社交账号），无需手动指定采集器，**一键扫描，智能路由**。

#### 🧩 模块化注册表架构

采用插件化注册表设计，采集器、分析器、导出器均可独立开发与注册，**扩展新功能只需实现基类接口**，无需修改核心代码。

#### 💻 跨平台支持

完美运行于 **Linux**、**macOS**、**Windows** 全平台，纯 Python 实现无编译依赖。

---

### 🚀 快速开始

#### 环境要求

- **Python 3.8** 或更高版本
- **pip** 包管理器
- 网络连接（用于情报数据查询）

#### 安装

**方式一：从 PyPI 安装（推荐）**

```bash
pip install git+https://github.com/gitstq/IntelScope.git
```

**方式二：克隆仓库后本地安装**

```bash
git clone https://github.com/gitstq/IntelScope.git
cd IntelScope
pip install .
```

#### 验证安装

```bash
intelscope --help
```

看到帮助信息输出即表示安装成功！🎉

#### 第一次扫描

```bash
# 扫描一个域名
intelscope scan example.com

# 扫描一个 IP 地址
intelscope scan 8.8.8.8

# 扫描一个 URL
intelscope scan https://example.com

# 扫描一个哈希值
intelscope scan 5d41402abc4b2a76b9719d911017c592

# 扫描一个邮箱地址
intelscope scan user@example.com
```

就是这么简单！IntelScope 会自动识别目标类型并调用对应的采集器。🎯

---

### 📖 详细使用指南

#### 1. 情报扫描

`scan` 命令是 IntelScope 的核心功能，支持对多种类型的目标进行情报采集。

```bash
# 基本扫描
intelscope scan <target>

# 指定采集器
intelscope scan example.com --collectors dns,domain

# 指定输出文件
intelscope scan example.com -o result.json

# 启用详细模式
intelscope scan example.com -v
```

**支持的目标类型：**

| 类型 | 识别规则 | 自动调用采集器 |
|------|----------|----------------|
| IPv4 地址 | `x.x.x.x` 格式 | IP 采集器 |
| IPv6 地址 | 包含 `:` 的地址格式 | IP 采集器 |
| 域名 | 标准 FQDN 格式 | DNS + 域名采集器 |
| URL | 以 `http://` 或 `https://` 开头 | URL + 域名采集器 |
| 哈希值 | 32/40/64 位十六进制字符串 | 哈希采集器 |
| 邮箱 | 包含 `@` 的标准邮箱格式 | 邮箱采集器 |
| 社交账号 | 以 `@` 开头的用户名 | 社交媒体采集器 |

#### 2. 情报分析

对已采集的情报数据进行深度分析，发现隐藏的关联与风险。

```bash
# 对扫描结果进行关联分析
intelscope analyze result.json

# 指定分析器
intelscope analyze result.json --analyzers correlation,risk

# 生成时间线
intelscope analyze result.json --analyzers timeline
```

#### 3. 报告生成

将情报数据导出为多种格式，满足不同场景需求。

```bash
# 导出为 JSON 格式
intelscope report result.json -f json -o report.json

# 导出为 HTML 可视化报告
intelscope report result.json -f html -o report.html

# 导出为 Markdown 文档
intelscope report result.json -f markdown -o report.md

# 导出为 CSV 表格
intelscope report result.json -f csv -o report.csv
```

#### 4. TUI 仪表板

启动交互式终端仪表板，以可视化方式浏览情报数据。

```bash
# 从扫描结果启动仪表板
intelscope dashboard result.json

# 启动空仪表板
intelscope dashboard
```

> ⌨️ **提示**：仪表板支持键盘导航，使用方向键切换视图，`q` 键退出。

#### 5. 查看可用采集器

列出所有已注册的情报采集器及其说明。

```bash
intelscope collectors
```

---

### 💡 设计思路与迭代规划

#### 架构设计哲学

IntelScope 的架构遵循以下核心原则：

- **🎯 零依赖原则** —— 仅使用 Python 标准库，确保在任何环境下都能运行
- **🧩 模块化设计** —— 采集器、分析器、导出器均通过注册表管理，松耦合高内聚
- **🔌 可扩展性** —— 新增功能只需继承基类并注册，无需修改核心引擎
- **🚀 性能优先** —— 异步并发采集，最大化网络利用率
- **🛡️ 安全默认** —— 不存储敏感信息，不建立持久连接，不留痕迹

#### 项目结构

```
IntelScope/
├── intelscope/
│   ├── __init__.py          # 包入口
│   ├── __main__.py          # CLI 入口点
│   ├── engine.py            # 核心引擎
│   ├── models.py            # 数据模型
│   ├── collectors/          # 情报采集器模块
│   │   ├── base.py          # 采集器基类
│   │   ├── dns.py           # DNS 采集器
│   │   ├── ip.py            # IP 采集器
│   │   ├── domain.py        # 域名采集器
│   │   ├── url.py           # URL 采集器
│   │   ├── hash.py          # 哈希采集器
│   │   ├── email.py         # 邮箱采集器
│   │   └── social.py        # 社交媒体采集器
│   ├── analyzers/           # 分析引擎模块
│   │   ├── base.py          # 分析器基类
│   │   ├── correlation.py   # 关联分析
│   │   ├── timeline.py      # 时间线分析
│   │   ├── risk.py          # 风险评估
│   │   └── summary.py       # 摘要统计
│   ├── exporters/           # 导出器模块
│   │   ├── base.py          # 导出器基类
│   │   ├── json_exporter.py # JSON 导出
│   │   ├── html_exporter.py # HTML 导出
│   │   ├── markdown_exporter.py # Markdown 导出
│   │   └── csv_exporter.py  # CSV 导出
│   ├── tui/                 # TUI 仪表板
│   │   ├── dashboard.py     # 仪表板主界面
│   │   └── widgets.py       # UI 组件
│   └── utils/               # 工具模块
│       ├── colors.py        # 终端颜色
│       ├── config.py        # 配置管理
│       ├── http.py          # HTTP 客户端
│       └── validators.py    # 输入验证
├── pyproject.toml           # 项目配置
├── setup.py                 # 安装脚本
├── requirements.txt         # 依赖清单（空）
└── LICENSE                  # MIT 协议
```

#### 迭代规划

| 阶段 | 内容 | 状态 |
|------|------|------|
| **v1.0** | 核心框架 + 7 采集器 + 4 分析器 + 4 导出格式 + TUI | ✅ 已完成 |
| **v1.1** | 代理支持、速率限制、缓存机制 | 🔄 规划中 |
| **v1.2** | 插件市场、社区采集器仓库 | 📋 待规划 |
| **v2.0** | Web UI、API 服务、分布式采集 | 🔮 远期愿景 |

---

### 📦 打包与部署指南

#### 本地开发安装

```bash
# 克隆仓库
git clone https://github.com/gitstq/IntelScope.git
cd IntelScope

# 以开发模式安装（可编辑模式）
pip install -e .

# 验证
intelscope --version
```

#### 构建分发包

```bash
# 安装构建工具
pip install build

# 构建 sdist 和 wheel
python -m build

# 构建产物位于 dist/ 目录
ls dist/
```

#### Docker 部署

```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir .

ENTRYPOINT ["intelscope"]
```

```bash
# 构建镜像
docker build -t intelscope .

# 运行扫描
docker run --rm intelscope scan example.com
```

#### 离线部署

由于 **零外部依赖**，IntelScope 非常适合在隔离网络环境中部署：

```bash
# 在有网络的机器上下载
pip download git+https://github.com/gitstq/IntelScope.git -d ./intelscope_pkg

# 传输到离线环境后安装
pip install --no-index --find-links=./intelscope_pkg intelscope
```

---

### 🤝 贡献指南

我们欢迎并感谢所有形式的贡献！无论是提交 Bug 报告、改进文档，还是开发新功能，每一份力量都让 IntelScope 变得更好。

#### 贡献流程

1. **Fork** 本仓库
2. 创建特性分支：`git checkout -b feature/amazing-feature`
3. 提交更改：`git commit -m 'Add some amazing feature'`
4. 推送分支：`git push origin feature/amazing-feature`
5. 提交 **Pull Request**

#### 开发新采集器

只需三步即可扩展新的情报采集能力：

```python
# 1. 继承 BaseCollector 基类
from intelscope.collectors.base import BaseCollector

class MyCollector(BaseCollector):
    name = "my_collector"
    description = "我的自定义采集器"

    def collect(self, target):
        # 2. 实现采集逻辑
        results = do_something(target)
        # 3. 返回结构化结果
        return results
```

#### 代码规范

- 遵循 **PEP 8** 编码规范
- 编写清晰的 **文档字符串**
- 添加必要的 **单元测试**
- 保持 **零外部依赖** 原则

#### 提交规范

使用 [Conventional Commits](https://www.conventionalcommits.org/) 格式：

```
feat: 新增 XXX 采集器
fix: 修复 XXX 分析器的边界情况
docs: 更新 README 文档
refactor: 重构 XXX 模块
```

---

### 📄 开源协议

本项目基于 **[MIT License](https://opensource.org/licenses/MIT)** 开源。

```
MIT License

Copyright (c) 2024 IntelScope Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<p align="center">
  Made with ❤️ by <a href="https://github.com/gitstq/IntelScope">IntelScope Team</a>
</p>

---

## 繁體中文

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License">
  <img src="https://img.shields.io/badge/Dependencies-Zero-success.svg" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/Platform-Cross%20Platform-informational.svg" alt="Cross Platform">
</p>

<h1 align="center">🔍 IntelScope</h1>

<p align="center">
  <strong>輕量級終端 OSINT 情報聚合與視覺化 CLI 引擎</strong><br>
  <em>純 Python · 零外部依賴 · 模組化註冊表架構</em>
</p>

<p align="center">
  <a href="#简体中文">简体中文</a> ·
  <a href="#繁體中文">繁體中文</a> ·
  <a href="#english">English</a>
</p>

---

### 🎉 專案介紹

**IntelScope** 是一款專為安全研究人員、滲透測試工程師與威脅情報分析師量身打造的 **輕量級終端 OSINT（開源情報）聚合與視覺化 CLI 引擎**。

它完全基於 **純 Python 3.8+** 建構，**零外部依賴**，安裝即可使用。無論您是在受限的網路環境中進行快速偵察，還是在終端中建構自動化情報流水線，IntelScope 都能為您提供強大而靈活的支援。

> 💡 **核心理念**：讓 OSINT 情報採集與分析像呼吸一樣自然 —— 簡單、高效、優雅。

---

### ✨ 核心特性

#### 🔎 七大情報採集器

| 採集器 | 說明 | 範例目標 |
|--------|------|----------|
| **DNS 採集器** | 解析網域 DNS 記錄（A/AAAA/MX/TXT/NS/CNAME/SOA） | `example.com` |
| **IP 採集器** | 查詢 IP 位址地理位置、ASN、反向解析等資訊 | `8.8.8.8` |
| **網域採集器** | 取得網域 WHOIS 資訊、註冊詳情、名稱伺服器 | `example.com` |
| **URL 採集器** | 分析 URL 結構、擷取參數、偵測安全特徵 | `https://example.com/path?q=test` |
| **雜湊採集器** | 識別雜湊類型、查詢已知惡意雜湊資料庫 | `5d41402abc4b2a76b9719d911017c592` |
| **電子郵件採集器** | 查詢電子郵件關聯網域、外洩記錄、社群帳號 | `user@example.com` |
| **社群媒體採集器** | 檢索社群媒體帳號公開資訊與關聯資料 | `@username` |

#### 🧠 四大分析引擎

- **🔗 關聯分析** —— 自動發現情報實體之間的隱藏關聯，建構知識圖譜
- **📅 時間線分析** —— 按時間維度梳理事件脈絡，還原攻擊鏈路
- **⚠️ 風險評估** —— 基於多維度指標對目標進行綜合風險評級
- **📊 摘要統計** —— 彙總關鍵指標，產生結構化情報摘要

#### 📤 四種匯出格式

- **JSON** —— 結構化資料，便於程式化處理與 API 整合
- **HTML** —— 互動式視覺化報告，可直接在瀏覽器中檢視
- **Markdown** —— 輕量級文件格式，適合歸檔與分享
- **CSV** —— 表格資料，方便匯入 Excel 或其他分析工具

#### 🎛️ TUI 互動式儀表板

內建終端 UI 儀表板，即時展示情報資料，支援鍵盤導航與互動操作，無需離開終端即可完成全流程分析。

#### 🎯 智慧目標識別

自動識別輸入目標的類型（IP / 網域 / URL / 雜湊 / 電子郵件 / 社群帳號），無需手動指定採集器，**一鍵掃描，智慧路由**。

#### 🧩 模組化註冊表架構

採用外掛化註冊表設計，採集器、分析器、匯出器均可獨立開發與註冊，**擴充新功能只需實作基類介面**，無需修改核心程式碼。

#### 💻 跨平台支援

完美運行於 **Linux**、**macOS**、**Windows** 全平台，純 Python 實現無編譯依賴。

---

### 🚀 快速開始

#### 環境需求

- **Python 3.8** 或更高版本
- **pip** 套件管理器
- 網路連線（用於情報資料查詢）

#### 安裝

**方式一：從 PyPI 安裝（推薦）**

```bash
pip install git+https://github.com/gitstq/IntelScope.git
```

**方式二：複製倉庫後本機安裝**

```bash
git clone https://github.com/gitstq/IntelScope.git
cd IntelScope
pip install .
```

#### 驗證安裝

```bash
intelscope --help
```

看到幫助資訊輸出即表示安裝成功！🎉

#### 第一次掃描

```bash
# 掃描一個網域
intelscope scan example.com

# 掃描一個 IP 位址
intelscope scan 8.8.8.8

# 掃描一個 URL
intelscope scan https://example.com

# 掃描一個雜湊值
intelscope scan 5d41402abc4b2a76b9719d911017c592

# 掃描一個電子郵件地址
intelscope scan user@example.com
```

就是這麼簡單！IntelScope 會自動識別目標類型並呼叫對應的採集器。🎯

---

### 📖 詳細使用指南

#### 1. 情報掃描

`scan` 指令是 IntelScope 的核心功能，支援對多種類型的目標進行情報採集。

```bash
# 基本掃描
intelscope scan <target>

# 指定採集器
intelscope scan example.com --collectors dns,domain

# 指定輸出檔案
intelscope scan example.com -o result.json

# 啟用詳細模式
intelscope scan example.com -v
```

**支援的目標類型：**

| 類型 | 識別規則 | 自動呼叫採集器 |
|------|----------|----------------|
| IPv4 位址 | `x.x.x.x` 格式 | IP 採集器 |
| IPv6 位址 | 包含 `:` 的位址格式 | IP 採集器 |
| 網域 | 標準 FQDN 格式 | DNS + 網域採集器 |
| URL | 以 `http://` 或 `https://` 開頭 | URL + 網域採集器 |
| 雜湊值 | 32/40/64 位十六進位字串 | 雜湊採集器 |
| 電子郵件 | 包含 `@` 的標準電子郵件格式 | 電子郵件採集器 |
| 社群帳號 | 以 `@` 開頭的使用者名稱 | 社群媒體採集器 |

#### 2. 情報分析

對已採集的情報資料進行深度分析，發現隱藏的關聯與風險。

```bash
# 對掃描結果進行關聯分析
intelscope analyze result.json

# 指定分析器
intelscope analyze result.json --analyzers correlation,risk

# 產生時間線
intelscope analyze result.json --analyzers timeline
```

#### 3. 報告產生

將情報資料匯出為多種格式，滿足不同場景需求。

```bash
# 匯出為 JSON 格式
intelscope report result.json -f json -o report.json

# 匯出為 HTML 視覺化報告
intelscope report result.json -f html -o report.html

# 匯出為 Markdown 文件
intelscope report result.json -f markdown -o report.md

# 匯出為 CSV 表格
intelscope report result.json -f csv -o report.csv
```

#### 4. TUI 儀表板

啟動互動式終端儀表板，以視覺化方式瀏覽情報資料。

```bash
# 從掃描結果啟動儀表板
intelscope dashboard result.json

# 啟動空儀表板
intelscope dashboard
```

> ⌨️ **提示**：儀表板支援鍵盤導航，使用方向鍵切換檢視，`q` 鍵退出。

#### 5. 檢視可用採集器

列出所有已註冊的情報採集器及其說明。

```bash
intelscope collectors
```

---

### 💡 設計思路與迭代規劃

#### 架構設計哲學

IntelScope 的架構遵循以下核心原則：

- **🎯 零依賴原則** —— 僅使用 Python 標準函式庫，確保在任何環境下都能運行
- **🧩 模組化設計** —— 採集器、分析器、匯出器均透過註冊表管理，鬆耦合高內聚
- **🔌 可擴充性** —— 新增功能只需繼承基類並註冊，無需修改核心引擎
- **🚀 效能優先** —— 非同步並行採集，最大化網路利用率
- **🛡️ 安全預設** —— 不儲存敏感資訊，不建立持久連線，不留痕跡

#### 專案結構

```
IntelScope/
├── intelscope/
│   ├── __init__.py          # 套件入口
│   ├── __main__.py          # CLI 入口點
│   ├── engine.py            # 核心引擎
│   ├── models.py            # 資料模型
│   ├── collectors/          # 情報採集器模組
│   │   ├── base.py          # 採集器基類
│   │   ├── dns.py           # DNS 採集器
│   │   ├── ip.py            # IP 採集器
│   │   ├── domain.py        # 網域採集器
│   │   ├── url.py           # URL 採集器
│   │   ├── hash.py          # 雜湊採集器
│   │   ├── email.py         # 電子郵件採集器
│   │   └── social.py        # 社群媒體採集器
│   ├── analyzers/           # 分析引擎模組
│   │   ├── base.py          # 分析器基類
│   │   ├── correlation.py   # 關聯分析
│   │   ├── timeline.py      # 時間線分析
│   │   ├── risk.py          # 風險評估
│   │   └── summary.py       # 摘要統計
│   ├── exporters/           # 匯出器模組
│   │   ├── base.py          # 匯出器基類
│   │   ├── json_exporter.py # JSON 匯出
│   │   ├── html_exporter.py # HTML 匯出
│   │   ├── markdown_exporter.py # Markdown 匯出
│   │   └── csv_exporter.py  # CSV 匯出
│   ├── tui/                 # TUI 儀表板
│   │   ├── dashboard.py     # 儀表板主介面
│   │   └── widgets.py       # UI 元件
│   └── utils/               # 工具模組
│       ├── colors.py        # 終端顏色
│       ├── config.py        # 設定管理
│       ├── http.py          # HTTP 用戶端
│       └── validators.py    # 輸入驗證
├── pyproject.toml           # 專案設定
├── setup.py                 # 安裝腳本
├── requirements.txt         # 依賴清單（空）
└── LICENSE                  # MIT 授權條款
```

#### 迭代規劃

| 階段 | 內容 | 狀態 |
|------|------|------|
| **v1.0** | 核心框架 + 7 採集器 + 4 分析器 + 4 匯出格式 + TUI | ✅ 已完成 |
| **v1.1** | 代理支援、速率限制、快取機制 | 🔄 規劃中 |
| **v1.2** | 外掛市集、社群採集器倉庫 | 📋 待規劃 |
| **v2.0** | Web UI、API 服務、分散式採集 | 🔮 遠期願景 |

---

### 📦 打包與部署指南

#### 本機開發安裝

```bash
# 複製倉庫
git clone https://github.com/gitstq/IntelScope.git
cd IntelScope

# 以開發模式安裝（可編輯模式）
pip install -e .

# 驗證
intelscope --version
```

#### 建構分發套件

```bash
# 安裝建構工具
pip install build

# 建構 sdist 和 wheel
python -m build

# 建構產物位於 dist/ 目錄
ls dist/
```

#### Docker 部署

```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir .

ENTRYPOINT ["intelscope"]
```

```bash
# 建構映像檔
docker build -t intelscope .

# 執行掃描
docker run --rm intelscope scan example.com
```

#### 離線部署

由於 **零外部依賴**，IntelScope 非常適合在隔離網路環境中部署：

```bash
# 在有網路的機器上下載
pip download git+https://github.com/gitstq/IntelScope.git -d ./intelscope_pkg

# 傳輸到離線環境後安裝
pip install --no-index --find-links=./intelscope_pkg intelscope
```

---

### 🤝 貢獻指南

我們歡迎並感謝所有形式的貢獻！無論是提交 Bug 回報、改進文件，還是開發新功能，每一份力量都讓 IntelScope 變得更好。

#### 貢獻流程

1. **Fork** 本倉庫
2. 建立特性分支：`git checkout -b feature/amazing-feature`
3. 提交變更：`git commit -m 'Add some amazing feature'`
4. 推送分支：`git push origin feature/amazing-feature`
5. 提交 **Pull Request**

#### 開發新採集器

只需三步即可擴充新的情報採集能力：

```python
# 1. 繼承 BaseCollector 基類
from intelscope.collectors.base import BaseCollector

class MyCollector(BaseCollector):
    name = "my_collector"
    description = "我的自訂採集器"

    def collect(self, target):
        # 2. 實作採集邏輯
        results = do_something(target)
        # 3. 回傳結構化結果
        return results
```

#### 程式碼規範

- 遵循 **PEP 8** 編碼規範
- 撰寫清晰的 **文件字串**
- 新增必要的 **單元測試**
- 保持 **零外部依賴** 原則

#### 提交規範

使用 [Conventional Commits](https://www.conventionalcommits.org/) 格式：

```
feat: 新增 XXX 採集器
fix: 修復 XXX 分析器的邊界情況
docs: 更新 README 文件
refactor: 重構 XXX 模組
```

---

### 📄 開源授權條款

本專案基於 **[MIT License](https://opensource.org/licenses/MIT)** 開源。

```
MIT License

Copyright (c) 2024 IntelScope Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<p align="center">
  Made with ❤️ by <a href="https://github.com/gitstq/IntelScope">IntelScope Team</a>
</p>

---

## English

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License">
  <img src="https://img.shields.io/badge/Dependencies-Zero-success.svg" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/Platform-Cross%20Platform-informational.svg" alt="Cross Platform">
</p>

<h1 align="center">🔍 IntelScope</h1>

<p align="center">
  <strong>Lightweight Terminal OSINT Intelligence Aggregation & Visualization CLI Engine</strong><br>
  <em>Pure Python · Zero Dependencies · Modular Registry Architecture</em>
</p>

<p align="center">
  <a href="#简体中文">简体中文</a> ·
  <a href="#繁體中文">繁體中文</a> ·
  <a href="#english">English</a>
</p>

---

### 🎉 About IntelScope

**IntelScope** is a **lightweight terminal-based OSINT (Open Source Intelligence) aggregation and visualization CLI engine** built for security researchers, penetration testers, and threat intelligence analysts.

Built entirely with **pure Python 3.8+** and **zero external dependencies**, it works right out of the box. Whether you're conducting rapid reconnaissance in a constrained network environment or building automated intelligence pipelines from the terminal, IntelScope delivers powerful and flexible support.

> 💡 **Core Philosophy**: Make OSINT intelligence gathering and analysis as natural as breathing — simple, efficient, and elegant.

---

### ✨ Key Features

#### 🔎 Seven Intelligence Collectors

| Collector | Description | Example Target |
|-----------|-------------|----------------|
| **DNS Collector** | Resolves DNS records (A/AAAA/MX/TXT/NS/CNAME/SOA) | `example.com` |
| **IP Collector** | Queries IP geolocation, ASN, reverse DNS, and more | `8.8.8.8` |
| **Domain Collector** | Retrieves WHOIS info, registration details, name servers | `example.com` |
| **URL Collector** | Analyzes URL structure, extracts parameters, detects security indicators | `https://example.com/path?q=test` |
| **Hash Collector** | Identifies hash types, queries known malicious hash databases | `5d41402abc4b2a76b9719d911017c592` |
| **Email Collector** | Queries email-associated domains, breach records, social accounts | `user@example.com` |
| **Social Media Collector** | Retrieves public social media profile info and associated data | `@username` |

#### 🧠 Four Analysis Engines

- **🔗 Correlation Analysis** — Automatically discovers hidden relationships between intelligence entities and builds knowledge graphs
- **📅 Timeline Analysis** — Organizes events along a temporal dimension to reconstruct attack chains
- **⚠️ Risk Assessment** — Performs comprehensive risk scoring based on multi-dimensional indicators
- **📊 Summary Statistics** — Aggregates key metrics and generates structured intelligence summaries

#### 📤 Four Export Formats

- **JSON** — Structured data for programmatic processing and API integration
- **HTML** — Interactive visual reports viewable directly in any browser
- **Markdown** — Lightweight document format ideal for archiving and sharing
- **CSV** — Tabular data for easy import into Excel or other analysis tools

#### 🎛️ TUI Interactive Dashboard

A built-in terminal UI dashboard displays intelligence data in real time with keyboard navigation and interactive controls — complete your entire analysis workflow without ever leaving the terminal.

#### 🎯 Smart Target Identification

Automatically detects the type of input target (IP / Domain / URL / Hash / Email / Social Account) without manual collector specification. **One command, intelligent routing.**

#### 🧩 Modular Registry Architecture

A plugin-based registry design allows collectors, analyzers, and exporters to be developed and registered independently. **Extending functionality is as simple as implementing a base class interface** — no modifications to the core engine required.

#### 💻 Cross-Platform Support

Runs flawlessly on **Linux**, **macOS**, and **Windows**. Pure Python implementation means no compilation dependencies.

---

### 🚀 Quick Start

#### Prerequisites

- **Python 3.8** or later
- **pip** package manager
- Internet connection (for intelligence data queries)

#### Installation

**Option 1: Install from GitHub (Recommended)**

```bash
pip install git+https://github.com/gitstq/IntelScope.git
```

**Option 2: Clone and install locally**

```bash
git clone https://github.com/gitstq/IntelScope.git
cd IntelScope
pip install .
```

#### Verify Installation

```bash
intelscope --help
```

If you see the help output, you're all set! 🎉

#### Your First Scan

```bash
# Scan a domain
intelscope scan example.com

# Scan an IP address
intelscope scan 8.8.8.8

# Scan a URL
intelscope scan https://example.com

# Scan a hash
intelscope scan 5d41402abc4b2a76b9719d911017c592

# Scan an email address
intelscope scan user@example.com
```

It's that simple! IntelScope automatically identifies the target type and invokes the appropriate collectors. 🎯

---

### 📖 Detailed Usage Guide

#### 1. Intelligence Scanning

The `scan` command is the core feature of IntelScope, supporting intelligence gathering across multiple target types.

```bash
# Basic scan
intelscope scan <target>

# Specify collectors
intelscope scan example.com --collectors dns,domain

# Specify output file
intelscope scan example.com -o result.json

# Enable verbose mode
intelscope scan example.com -v
```

**Supported Target Types:**

| Type | Detection Rule | Auto-Invoked Collectors |
|------|---------------|------------------------|
| IPv4 Address | `x.x.x.x` format | IP Collector |
| IPv6 Address | Contains `:` address format | IP Collector |
| Domain | Standard FQDN format | DNS + Domain Collectors |
| URL | Starts with `http://` or `https://` | URL + Domain Collectors |
| Hash | 32/40/64-character hex string | Hash Collector |
| Email | Standard email format containing `@` | Email Collector |
| Social Account | Username starting with `@` | Social Media Collector |

#### 2. Intelligence Analysis

Perform deep analysis on collected intelligence data to uncover hidden correlations and risks.

```bash
# Run correlation analysis on scan results
intelscope analyze result.json

# Specify analyzers
intelscope analyze result.json --analyzers correlation,risk

# Generate a timeline
intelscope analyze result.json --analyzers timeline
```

#### 3. Report Generation

Export intelligence data in multiple formats to suit different use cases.

```bash
# Export as JSON
intelscope report result.json -f json -o report.json

# Export as HTML visual report
intelscope report result.json -f html -o report.html

# Export as Markdown document
intelscope report result.json -f markdown -o report.md

# Export as CSV spreadsheet
intelscope report result.json -f csv -o report.csv
```

#### 4. TUI Dashboard

Launch the interactive terminal dashboard to visually browse intelligence data.

```bash
# Launch dashboard from scan results
intelscope dashboard result.json

# Launch empty dashboard
intelscope dashboard
```

> ⌨️ **Tip**: The dashboard supports keyboard navigation. Use arrow keys to switch views and press `q` to quit.

#### 5. List Available Collectors

List all registered intelligence collectors with their descriptions.

```bash
intelscope collectors
```

---

### 💡 Design Philosophy & Roadmap

#### Architectural Principles

IntelScope's architecture is guided by these core principles:

- **🎯 Zero Dependencies** — Uses only the Python standard library, ensuring it runs in any environment
- **🧩 Modular Design** — Collectors, analyzers, and exporters are managed through a registry with loose coupling and high cohesion
- **🔌 Extensibility** — New features only require inheriting a base class and registering — no core engine modifications needed
- **🚀 Performance First** — Asynchronous concurrent collection to maximize network utilization
- **🛡️ Secure by Default** — No persistent storage of sensitive data, no long-lived connections, no traces left behind

#### Project Structure

```
IntelScope/
├── intelscope/
│   ├── __init__.py          # Package entry point
│   ├── __main__.py          # CLI entry point
│   ├── engine.py            # Core engine
│   ├── models.py            # Data models
│   ├── collectors/          # Intelligence collectors module
│   │   ├── base.py          # Collector base class
│   │   ├── dns.py           # DNS Collector
│   │   ├── ip.py            # IP Collector
│   │   ├── domain.py        # Domain Collector
│   │   ├── url.py           # URL Collector
│   │   ├── hash.py          # Hash Collector
│   │   ├── email.py         # Email Collector
│   │   └── social.py        # Social Media Collector
│   ├── analyzers/           # Analysis engines module
│   │   ├── base.py          # Analyzer base class
│   │   ├── correlation.py   # Correlation Analysis
│   │   ├── timeline.py      # Timeline Analysis
│   │   ├── risk.py          # Risk Assessment
│   │   └── summary.py       # Summary Statistics
│   ├── exporters/           # Exporters module
│   │   ├── base.py          # Exporter base class
│   │   ├── json_exporter.py # JSON Export
│   │   ├── html_exporter.py # HTML Export
│   │   ├── markdown_exporter.py # Markdown Export
│   │   └── csv_exporter.py  # CSV Export
│   ├── tui/                 # TUI Dashboard
│   │   ├── dashboard.py     # Dashboard main interface
│   │   └── widgets.py       # UI widgets
│   └── utils/               # Utilities module
│       ├── colors.py        # Terminal colors
│       ├── config.py        # Configuration management
│       ├── http.py          # HTTP client
│       └── validators.py    # Input validation
├── pyproject.toml           # Project configuration
├── setup.py                 # Installation script
├── requirements.txt         # Dependencies (empty)
└── LICENSE                  # MIT License
```

#### Roadmap

| Phase | Content | Status |
|-------|---------|--------|
| **v1.0** | Core framework + 7 collectors + 4 analyzers + 4 export formats + TUI | ✅ Done |
| **v1.1** | Proxy support, rate limiting, caching mechanism | 🔄 Planned |
| **v1.2** | Plugin marketplace, community collector repository | 📋 TBD |
| **v2.0** | Web UI, API service, distributed collection | 🔮 Long-term Vision |

---

### 📦 Packaging & Deployment Guide

#### Local Development Setup

```bash
# Clone the repository
git clone https://github.com/gitstq/IntelScope.git
cd IntelScope

# Install in editable (development) mode
pip install -e .

# Verify
intelscope --version
```

#### Building Distribution Packages

```bash
# Install build tools
pip install build

# Build sdist and wheel
python -m build

# Built artifacts are in the dist/ directory
ls dist/
```

#### Docker Deployment

```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir .

ENTRYPOINT ["intelscope"]
```

```bash
# Build the image
docker build -t intelscope .

# Run a scan
docker run --rm intelscope scan example.com
```

#### Air-Gapped Deployment

Thanks to its **zero external dependencies**, IntelScope is ideal for deployment in isolated network environments:

```bash
# Download on a machine with internet access
pip download git+https://github.com/gitstq/IntelScope.git -d ./intelscope_pkg

# Transfer to the air-gapped environment and install
pip install --no-index --find-links=./intelscope_pkg intelscope
```

---

### 🤝 Contributing

We welcome and appreciate contributions of all kinds! Whether it's filing a bug report, improving documentation, or developing new features, every contribution makes IntelScope better.

#### Contribution Workflow

1. **Fork** this repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Commit your changes: `git commit -m 'Add some amazing feature'`
4. Push to the branch: `git push origin feature/amazing-feature`
5. Submit a **Pull Request**

#### Developing a New Collector

Extending IntelScope with a new intelligence collector takes just three steps:

```python
# 1. Inherit from the BaseCollector base class
from intelscope.collectors.base import BaseCollector

class MyCollector(BaseCollector):
    name = "my_collector"
    description = "My custom collector"

    def collect(self, target):
        # 2. Implement your collection logic
        results = do_something(target)
        # 3. Return structured results
        return results
```

#### Code Standards

- Follow **PEP 8** coding conventions
- Write clear **docstrings**
- Add appropriate **unit tests**
- Maintain the **zero external dependencies** principle

#### Commit Convention

Use the [Conventional Commits](https://www.conventionalcommits.org/) format:

```
feat: add XXX collector
fix: resolve edge case in XXX analyzer
docs: update README documentation
refactor: refactor XXX module
```

---

### 📄 License

This project is released under the **[MIT License](https://opensource.org/licenses/MIT)**.

```
MIT License

Copyright (c) 2024 IntelScope Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<p align="center">
  Made with ❤️ by <a href="https://github.com/gitstq/IntelScope">IntelScope Team</a>
</p>
