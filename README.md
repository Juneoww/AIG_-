# AI-Infra-Scan Plus（AI-Infra-Guard 内网离线改造版）

> **致谢与合规声明**：本项目基于腾讯朱雀实验室开源项目 **Tencent Zhuque Lab AI-Infra-Guard**（<https://github.com/Tencent/AI-Infra-Guard>）进行内网离线化与工程增强改造，遵循 Apache-2.0 开源协议及 [NOTICE](./NOTICE) 归属要求。

---

## 一、项目定位与核心改造

本仓库面向**无外网/隔离内网环境**，在 AI-Infra-Guard 基础上完成了双服务架构解耦、程序与规则库分离交付、扫描稳定性修复及多格式轻量报告导出等改造，当前最新生产交付版本为 **`v1.1.2`**（对应规则库 `rules-2026.11.27-002`，共 5,642 条 YAML 规则）。

### 相对上游的主要增强
1. **纯内网离线部署与平滑升级**
   - 采用 `webserver`（Go + 嵌入前端）与 `agent`（Go + Python/`uv` + API Checker）双容器架构，支持 `pull_policy: never` 离线镜像导入；
   - 提供一体化升级脚本（`deploy-platform-v1.1.2.sh`），支持 `--check` 只读预检、维护窗口防火墙隔离、冷备份、健康/连接/知识库验收以及 `--rollback --backup` 数据无损回退。
2. **程序与规则库解耦交付**
   - 独立挂载宿主规则目录 `/opt/aig/rule-data`（`fingerprints`、`vuln`、`vuln_en`），平台升级与规则升级互不覆盖；
   - 规则更新脚本（`update-rules-*.sh`）支持 YAML 校验、合并保留现场自定义规则、默认拒绝未经审核的官方删除。
3. **全面开放并适配内网的扫描能力**
   - **AI 基础设施扫描（AI-Infra-Scan）**：支持 `full_tcp` / `fixed_ai` 端口扫描模式、私有网段与 HTTP 明文目标扫描、IPv4 CIDR 边界修复；
   - **MCP 安全扫描（Mcp-Scan）**：支持源码压缩包（`.zip / .tar.gz / .tgz / .whl`）、内网 GitLab/Gitea/`.git`/`SSH` 仓库地址及 MCP Server URL，内置 MCP 工具遮蔽（Tool Shadowing）检测规则；
   - **Skill 安全扫描（Skill-Scan）**：支持源码压缩包与内网 Git 仓库，集成语义切片与深度审计；
   - **Agent 安全扫描（Agent-Scan）**：支持在线对话接口探测（HTTP/自定义配置）及可选源码压缩包上传审计；
   - **模型红队评估 & 越狱评测（Model-Redteam-Report / Model-Jailbreak）**。
4. **多格式轻量化报告导出**
   - 针对大网段/多目标扫描原生打印动辄上千页的问题，在基础设施扫描、MCP/Skill 扫描与 Agent 扫描详情页统一提供导出菜单：
     - **CSV 表格（UTF-8 BOM）**：Excel 直接打开不乱码，便于漏洞筛选与派单；
     - **离线单文件交互式 HTML**：零外部依赖，支持关键词搜索、按严重级别/仅漏洞过滤及批量折叠展开；
     - **JSON 原始数据**：便于对接第三方平台或二次处理；
     - **精简版 PDF**：打印时自动隐藏无漏洞目标及冗长原始报文/截图，大幅压缩页数（完整 PDF 仍保留）。

---

## 二、版本发布记录（GitHub Releases）

所有大体积离线镜像与规则交付包均归档于 [GitHub Releases](https://github.com/Juneoww/AIG_-/releases)：

| 版本 | 说明 |
| --- | --- |
| [`v1.1.2`](https://github.com/Juneoww/AIG_-/releases/tag/v1.1.2)（Latest） | 2026-12-09 生产交付版：含 `deploy-platform-v1.1.2.sh` + 双镜像离线包 + `rules-2026.11.27-002` 规则包（多格式导出 + 内网 Git URL 适配） |
| [`v1.1.2-rc-20261127`](https://github.com/Juneoww/AIG_-/releases/tag/v1.1.2-rc-20261127) | 2026-11-27 上游 v4.6.12 选择性适配隔离验收基线包 |
| [`v1.1.1-ui1`](https://github.com/Juneoww/AIG_-/releases/tag/v1.1.1-ui1) | v1.1.1 全量端口选项 Web 修复补丁 |
| [`v1.1.0`](https://github.com/Juneoww/AIG_-/releases/tag/v1.1.0) | 首次内网离线双容器部署基线 |

---

## 三、目录结构

```text
.
├── cmd/
│   ├── cli/                  # Web 服务端与 CLI 主入口（嵌入前端静态资源）
│   └── agent/                # 独立 Agent 节点入口
├── common/
│   ├── agent/                # 扫描任务执行器（AI-Infra / MCP / Skill / Agent / Redteam）
│   ├── runner/               # 基础设施扫描引擎、端口调度与指纹识别
│   ├── websocket/            # WebSocket / HTTP API 与嵌入前端静态资源 (static/)
│   └── utils/                # 归档解压、Git 克隆、Chromium 截图与模型客户端
├── frontend/                 # React + Vite + TypeScript Web 前端源码
├── mcp-scan/                 # MCP 安全扫描 Python 引擎
├── skill-scan/               # Skill 安全扫描 Python 引擎（含语义切片与审计）
├── agent-scan/               # Agent 安全扫描 Python 引擎
├── AIG-PromptSecurity/       # 模型红队与越狱评测引擎
├── data/                     # 基础数据与内置知识库（独立基础设施规则由 /opt/aig/rule-data 挂载）
├── scripts/                  # 离线镜像构建、前端嵌入校验与平台升级/打包工具
│   ├── build-v112-images.py
│   ├── verify_embedded_frontend.py
│   └── platform/
├── docker-compose.intranet.yml
├── Dockerfile                # Web 镜像构建文件
└── Dockerfile_Agent          # Agent 镜像构建文件
```

---

## 四、内网升级部署指引（以 `v1.1.1-ui1` 升 `v1.1.2` 为例）

> 适用环境：Linux amd64，已部署 `aig-v111` 双服务（`/opt/aig/v1.1.1`）及独立规则目录 `/opt/aig/rule-data`。

### 1. 平台升级
从 [v1.1.2 Release](https://github.com/Juneoww/AIG_-/releases/tag/v1.1.2) 下载 `deploy-platform-v1.1.2.sh`、`AIG-platform-v1.1.2-linux-amd64.tar.gz`、`SHA256SUMS-platform.txt` 至服务器同一目录（如 `/opt/aig/packages/platform/v1.1.2/`）：

```bash
# 1. 校验摘要（可先改名为 SHA256SUMS 或直接核对）
sha256sum -c SHA256SUMS-platform.txt

# 2. 只读预检（不停止服务、不修改文件）
sudo bash deploy-platform-v1.1.2.sh --check

# 3. 维护窗口执行升级（需先在页面结束全部扫描与 API Checker 任务）
sudo bash deploy-platform-v1.1.2.sh
```

> 请保存屏幕输出的备份目录路径（如 `/opt/aig/backups/dual-v1.1.2-...`）。如需回退：
> ```bash
> sudo bash deploy-platform-v1.1.2.sh --rollback --backup /opt/aig/backups/实际备份目录名
> ```

### 2. 规则库升级（平台验收通过后执行）
从 [v1.1.2 Release](https://github.com/Juneoww/AIG_-/releases/tag/v1.1.2) 下载 `update-rules-2026.11.27-002-platform-v1.1.2.sh`、`rules-2026.11.27-002-platform-v1.1.2-intranet.tar.gz`、`SHA256SUMS-rules.txt` 至同一目录：

```bash
sha256sum -c SHA256SUMS-rules.txt
sudo bash update-rules-2026.11.27-002-platform-v1.1.2.sh
```

---

## 五、本地开发与离线构建

### 环境要求
- Go `1.23.2+`
- Node.js `20+` & `pnpm`
- Python `3.10+` & `uv`（用于运行或测试 Python 扫描器）
- Docker & Docker Compose v2（用于制作离线镜像包）

### 常用命令
```bash
# 1. 前端类型检查与构建
cd frontend
pnpm install
pnpm run build

# 2. 同步前端产物到 Go 嵌入目录（需保留 common/websocket/static/aigdocs、fonts、images）
# 同步 dist/assets/* 和 dist/index.html 至 common/websocket/static/

# 3. 后端 Go 测试
go test ./common/agent/... ./common/runner/... ./common/websocket/...

# 4. 平台升级脚本单元测试
python -m unittest discover -s scripts/platform -p "test_*.py"
```

---

## 六、开源协议与归属

本项目遵守 [Apache License 2.0](./LICENSE) 及 [NOTICE](./NOTICE)：

> **Based on Tencent Zhuque Lab AI-Infra-Guard**: <https://github.com/Tencent/AI-Infra-Guard>
