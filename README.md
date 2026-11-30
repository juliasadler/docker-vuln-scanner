# 基于 Docker 的自动化漏洞扫描器（前端展示层）

**一句话：把 GVM、AWVS、dirsearch 等多个扫描工具的调用、结果汇总、可视化展示与邮件告警，收进一个 Flask Web 界面，解决单一扫描工具检测覆盖不足、结果分散难看的问题。**

> 本仓库为本科毕业设计《基于 Docker 的自动化漏洞扫描器的设计与实现》的公开代码。**本仓只包含前端展示层代码**（Flask Web 应用：页面模板、接口路由、扫描任务编排与结果展示、报告导出、告警与日志管理等应用层逻辑）；系统整体设计见下文「系统整体架构」，但 GVM/OpenVAS、AWVS 等扫描引擎服务端与 MongoDB 服务端不在本仓内，需按部署说明另行准备。

## 本人职责

- 独立完成系统需求分析、概要设计与详细设计（八大模块划分、数据库设计、模块流程设计）。
- 独立完成本仓前端展示层的全部开发：Flask 应用（39 个页面/接口路由）、29 个页面模板、Bootstrap + ECharts 可视化界面、Session 登录与权限管理。
- 完成多工具集成与二次开发：在应用层封装 GVM/OpenVAS（GMP 协议）、AWVS（REST API）、dirsearch 的调用接口，统一任务下发、状态跟踪与结果入库；集成 69 个公开 POC 验证脚本与多线程扫描插件，做批量验证编排。
- 完成监控告警（SMTP 邮件）、报告导出（Word/PDF）、日志记录与筛选、Docker 容器化部署方案设计与联调测试。

说明：GVM/OpenVAS、AWVS、dirsearch、ECharts、Bootstrap、UEditor 等为第三方开源组件，本人工作为集成、封装与二次开发，不冒充其为自研（详见「第三方组件」）。

## 功能模块（八大模块）

| 模块 | 说明 | 本仓对应代码 |
|------|------|--------------|
| 注册登录 | Session 会话认证、pbkdf2_sha256 密码加密存储 | `inspection_main.py`、`check_login/` |
| 漏洞扫描 | 系统漏洞（GVM）、Web 漏洞（AWVS）、目录扫描（dirsearch）、POC 批量验证 | `check_gvm/`、`check_webscan/`、`check_dirsearch/`、`scan/` |
| 信息收集 | 设备存活、端口与服务、中间件、域名解析等信息收集 | `check_dev/`、`check_port/`、`check_info/`、`check_svr/` |
| 监控告警 | 设备/服务状态监控，异常邮件告警，告警阈值与历史 | `check_alarminfo/`、`check_alarmsetting/`、`crontab_mail/` |
| 可视化展示 | ECharts 图表、监控数据趋势、扫描结果看板 | `templates/`、`static/`、`charts/` |
| 报告下载 | 扫描报告生成与 Word/PDF 导出 | `Exportword.py`、`export_mongo_to_doc.py` |
| 用户管理 | 用户增删改、角色权限控制 | `inspection_main.py` 用户管理路由 |
| 日志管理 | 系统日志与用户操作日志的记录、筛选、导出、删除 | `logs/` |

可量化规模（2026-12-01 按仓内文件实测：路由以 `grep -c '@app.route' inspection_main.py` 计、模板以 `templates/*.html` 计、POC 以 `scan/poc/*.py` 计）：8 个功能模块、39 个 Flask 路由、29 个页面模板、69 个 POC 验证脚本、集成 4 类外部能力（GVM/OpenVAS、AWVS、dirsearch、SMTP 邮件）+ MongoDB 数据存储。

## 技术栈

- 后端：Python 3.9、Flask 3.0、Gevent（WSGI 服务，监听 80 端口）、PyMongo、Paramiko、Pandas、python-docx
- 前端：Bootstrap 4.4.1、jQuery 3.3.1、ECharts（仓内 min 版）、UEditor、WebUploader
- 数据存储：MongoDB（数据库名 `inspection`，连接参数走环境变量）
- 集成工具：GVM/OpenVAS（python-gvm，GMP 协议）、AWVS（REST API）、dirsearch（目录扫描）
- 部署：Docker / Docker Compose（本仓提供 Dockerfile 与 compose 示例，见下）

## 系统整体架构（设计口径）

系统整体按「检测—分析—告警—报告」全流程设计：

```
浏览器 ── Flask Web 应用（本仓：页面/路由/编排/展示）
              │
              ├── MongoDB（资产、扫描结果、告警、日志、用户）
              ├── GVM/OpenVAS 服务端（系统漏洞扫描，外部部署）
              ├── AWVS 服务端（Web 漏洞扫描，外部部署）
              ├── dirsearch（目录扫描，本仓集成其代码）
              ├── POC 脚本集 / 多线程插件（本仓 scan/、multiplay/）
              └── SMTP 邮件服务（告警通知）
```

容器化设计：Web 应用、MongoDB 与扫描引擎分别容器化部署，通过 Docker 实现标准化部署、环境隔离与快速扩展；扫描引擎侧在虚拟机/容器环境中独立运行，Web 应用通过 API/协议远程调用。

**本仓代码范围**：上图中的 Flask Web 应用全部代码（前端页面 + 应用层接口与编排逻辑）以及 dirsearch、POC 脚本等集成组件代码。**不在本仓**：GVM/OpenVAS 服务端、AWVS 服务端、MongoDB 服务端、虚拟机镜像与引擎侧部署脚本。

## 目录结构

```
.
├── inspection_main.py     # Flask 主应用入口（39 个路由，Gevent 监听 80 端口）
├── Awvs.py                # AWVS REST API 客户端封装（地址/密钥走环境变量）
├── gvm_openvas.py         # GVM/OpenVAS GMP 客户端封装（账号走环境变量）
├── Exportword.py          # 报告导出（Word）
├── check_*/               # 各功能模块（设备/端口/信息/服务/Web扫描/GVM/告警/登录等）
├── scan/                  # 扫描编排核心 + POC 验证脚本集（poc/ 下 69 个脚本）
├── multiplay/             # 多线程扫描插件集（第三方插件集成）
├── dirsearch/             # 第三方目录扫描工具（集成，见第三方组件说明）
├── charts/                # 图表数据接口
├── crontab_mail/          # 定时任务与邮件告警
├── logs/                  # 日志管理（查询/导出/删除）
├── config/                # 配置（settings.py + config.ini.example 示例）
├── templates/             # 29 个页面模板
├── static/                # 前端静态资源（Bootstrap/ECharts/UEditor 等）
├── tests/                 # 日志模块测试
├── Dockerfile             # 容器构建文件（未实测构建，见部署说明）
├── docker-compose.yml     # Compose 示例（Web + MongoDB）
└── requirements.txt       # Python 依赖
```

## 快速开始

### 方式一：Docker Compose（参考，未实测构建）

```bash
cp config/config.ini.example config/config.ini   # 按需修改其中的占位值
cp .env.example .env                             # 按需修改环境变量
docker compose up -d --build
# 浏览器访问 http://127.0.0.1:8080
```

说明：Dockerfile 与 compose 为本仓补齐的部署文件，**尚未在本机实测构建**；首次构建若遇依赖版本问题（个别依赖为毕设时期锁定版本），请按报错调整 `requirements.txt` 后重试。GVM/AWVS 引擎需另行部署，并通过环境变量把地址指向本应用。

### 方式二：本地运行

```bash
pip install -r requirements.txt
cp config/config.ini.example config/config.ini
# 准备 MongoDB 服务，并设置环境变量（见下）
python inspection_main.py
# 浏览器访问 http://127.0.0.1:80
```

首次启动时如用户表为空，应用会按环境变量 `ADMIN_INIT_PASSWORD` 创建管理员账号 `admin`（未设置该变量则不自动创建）；请在首次部署时设置强口令并妥善保管。本仓代码不内置任何真实口令，初始口令只从环境变量读取。

## 配置说明

所有敏感配置一律走环境变量或本地 `config.ini`（该文件已被 `.gitignore` 忽略，不进仓库）：

| 环境变量 | 用途 | 默认值 |
|----------|------|--------|
| `MONGODB_HOST` | MongoDB 地址 | `127.0.0.1` |
| `MONGODB_USER` / `MONGODB_PASSWORD` | MongoDB 账号 | 空（按需设置） |
| `AWVS_URL` | AWVS 服务地址 | `https://127.0.0.1:3443` |
| `AWVS_API_KEY` | AWVS API Key | 空（必填） |
| `GVM_USERNAME` / `GVM_PASSWORD` | GVM 账号 | `admin` / 空（必填） |
| `MAIL_USERNAME` / `MAIL_PASSWORD` / `MAIL_RECEIVERS` | 告警邮件账号与收件人 | 占位符（按需设置） |
| `ADMIN_INIT_PASSWORD` | 首次启动初始化管理员 `admin` 的口令（仅用户表为空时生效） | 空（未设置则不自动创建） |

`config/config.ini.example` 为邮件、GVM SSH 等配置的示例文件，复制为 `config/config.ini` 后填入自己的值。`.env.example` 为 Docker Compose 场景的环境变量示例。**示例文件中的占位值不可直接用于部署，部署前必须替换为自己的实际值。**

## 第三方组件

本项目集成以下第三方开源组件，其版权与许可归各自作者所有，本仓自研代码以 MIT 协议开源（见 LICENSE），第三方组件遵循其自身许可：

| 组件 | 用途 | 来源/许可 |
|------|------|-----------|
| dirsearch | Web 目录扫描 | maurosoria/dirsearch，GPL-2.0（代码位于 `dirsearch/`，含其字典与默认配置） |
| GVM / OpenVAS | 系统漏洞扫描引擎（外部服务，本仓仅含客户端调用代码） | Greenbone，GPL 系列 |
| AWVS | Web 漏洞扫描引擎（外部服务，本仓仅含 API 客户端代码） | Acunetix 商业产品，需自备授权 |
| POC 验证脚本（`scan/poc/`） | 常见漏洞验证脚本集 | 收集自公开安全社区与 GitHub 开源项目，各脚本头部注释保留原始出处（如有），仅供授权测试学习，版权归原作者 |
| multiplay 插件（`multiplay/`） | 多线程扫描插件集（含弱口令字典数据文件） | 收集自公开渠道，版权归原作者 |
| ECharts / Bootstrap / UEditor / WebUploader / jQuery | 前端图表与 UI | 各自开源许可（Apache-2.0 / MIT 等） |

## 免责声明

本项目为学习与毕业设计用途，**仅可用于已获授权的安全测试与教学环境**。使用者须自行确保扫描目标已取得合法授权；因未授权使用造成的任何后果由使用者自行承担，与作者无关。仓库中集成的 POC 脚本与扫描插件同理，仅供授权验证与学习研究。

## License

自研代码采用 MIT License（见 [LICENSE](LICENSE)）。第三方组件遵循其自身许可（见上表）：其中 `dirsearch/` 为 GPL-2.0，其许可证全文见 `dirsearch/LICENSE`，MIT 声明不覆盖该目录；分发本仓整体时须同时遵守各组件许可。

## 界面预览

以下截图取自毕业设计测试环境（目标地址等敏感信息已打码）：

**可视化展示仪表盘**（WEB 漏洞统计、端口启用统计、日志统计、设备漏洞统计）

![可视化展示仪表盘](docs/screenshots/01-dashboard.png)

**端口扫描**（端口状态管理与单端口增删）

![端口扫描](docs/screenshots/02-port-scan.png)

**扫描报告总结**（漏洞分级统计与风险评估）

![扫描报告总结](docs/screenshots/03-report-summary.png)
