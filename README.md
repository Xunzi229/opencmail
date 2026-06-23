# OpenCMail

网易邮箱（126 / 163 / yeah / 188）及 QQ 邮箱垃圾邮件检测工具。通过 IMAP 拉取收件箱邮件，结合预过滤规则与 OpenAI 兼容大模型判断垃圾邮件，支持待删队列确认后批量删除。

## 功能

- 网易 / QQ 邮箱 IMAP 登录（客户端授权码，非登录密码）
- 多账户支持
- 预过滤：白名单、无正文、自动学习白/黑名单
- OpenAI 兼容接口（可配置 `base_url`）
- 扫描结果写入待删队列，确认后再删除
- 支持检测后直接删除（`delete-spam`）

## 快速开始

```bash
# 1. 安装
pip install -e .

# 2. 复制配置
cp config.example.yaml config.yaml

# 3. 按下方「配置指南」填写授权码与取件相关设置

# 4. 扫描 → 查看 → 删除
opencmail scan --all
opencmail spam list
opencmail spam delete -y
```

全局选项（所有子命令可用）：

```bash
opencmail -c /path/to/config.yaml <子命令>
```

---

## 配置指南

### 一、邮箱授权码

OpenCMail 使用 **IMAP + 授权码** 登录，**不能使用邮箱登录密码**。授权码在网页邮箱中单独生成，生成后填入 `config.yaml` 的 `auth_code` 字段。

#### 网易邮箱（126 / 163 / yeah / 188）

1. 登录网页邮箱 → **设置** → **POP3/SMTP/IMAP**
2. 开启 **IMAP/SMTP 服务**
3. 点击 **新增授权密码**，按提示完成验证，将授权码填入 `auth_code`（只显示一次）
4. **收取选项** 选择 **收取全部邮件**（不要选「收取最近 30 天邮件」）

![网易邮箱授权码与收取邮件配置](data/网易邮箱授权码和收取邮件配置.png)

配置示例：

```yaml
accounts:
  - name: "个人126"
    address: "your@126.com"
    auth_code: "这里填授权码，不是登录密码"
    provider: "126"
```

| provider | 邮箱域名  | IMAP 服务器   |
|----------|-----------|---------------|
| 126      | @126.com  | imap.126.com  |
| 163      | @163.com  | imap.163.com  |
| yeah     | @yeah.net | imap.yeah.net |
| 188      | @188.com  | imap.188.com  |

#### QQ 邮箱

1. 登录 [QQ 邮箱](https://mail.qq.com) → **设置** → **账户**
2. 开启 **POP3/IMAP/SMTP 服务**
3. 点击 **生成授权码**，填入 `auth_code`（不是 QQ 登录密码）
4. **收取选项** 选择 **全部**，并勾选 **收取「我的文件夹」**

![QQ 邮箱授权码与收取邮件配置](data/qq邮箱授权码和收取邮件配置.png)

配置示例：

```yaml
accounts:
  - name: "QQ邮箱"
    address: "your@qq.com"
    auth_code: "这里填授权码，不是 QQ 密码"
    provider: "qq"
```

| provider | 邮箱域名 | IMAP 服务器  |
|----------|----------|--------------|
| qq       | @qq.com  | imap.qq.com  |

---

### 二、取件配置（避免只扫到部分邮件）

只能获取部分邮件，通常有 **两个原因**：邮箱网页端的收信范围限制，或 OpenCMail 扫描数量限制。

#### 1. 邮箱网页端

网易、QQ 的授权码与收信范围配置见上方截图，关键点是：

- **网易**：收取选项选 **收取全部邮件**
- **QQ**：收取选项选 **全部**，并勾选 **收取「我的文件夹」**

> 修改后建议等待几分钟再执行扫描。

#### 2. OpenCMail 扫描数量

即使邮箱端已放开，OpenCMail 默认也 **不会一次扫完全部收件箱**：

| 场景 | 实际行为 |
|------|----------|
| `opencmail scan` | 每账户只扫最新 **batch_size** 封（默认 **50**） |
| `opencmail scan -n 200` | 每账户扫最新 200 封 |
| `opencmail scan --all` | 扫描 IMAP 收件箱 **全部可见邮件**（按 batch_size 分批） |
| `opencmail list` | 默认只列出最新 **20** 封 |

`config.yaml` 中相关配置：

```yaml
detection:
  batch_size: 50          # scan 默认每账户拉取上限；--all 时每批处理数量
  body_max_chars: 2000    # 单封邮件正文截取长度（供检测用）
  concurrent_workers: 5   # 大模型并发检测数
```

**推荐做法：**

```bash
# 首次全量扫描
opencmail scan --all

# 日常增量扫描（可调大 batch_size 或 -n）
opencmail scan -n 100
```

**验证收件箱总量：** 执行 `opencmail list -n 1`，日志会输出类似 `共 700 封`，可对比网页邮箱收件箱数量是否一致。若明显偏少，请检查上方截图中的收信范围设置。

---

### 三、其他配置

完整配置模板见 [`config.example.yaml`](config.example.yaml)。

```yaml
openai:
  api_key: "sk-xxx"
  base_url: "https://api.openai.com/v1"   # 可改为中转 API 地址
  model: "gpt-4o-mini"

prefilter:
  empty_body_as_spam: true
  trusted_senders:        # 白名单：域名、完整邮箱、*@domain.com
    - "github.com"
    - "*@example.com"
  auto_learn:
    enabled: true
    consecutive_normal: 3   # 连续正常 N 次 → 自动加白名单
    consecutive_spam: 3     # 连续垃圾 N 次 → 自动加黑名单

spam_queue:
  storage: "spam_queue.json"   # 待删垃圾邮件队列文件

logging:
  dir: logs                    # 日志目录
```

---

## 使用指南

### 推荐工作流

检测与删除分离，建议先扫描、再确认、最后删除：

```bash
opencmail scan --all        # 1. 扫描（全量）
opencmail spam list         # 2. 查看待删列表
opencmail spam delete -y    # 3. 确认删除
```

### 命令一览

| 命令 | 说明 |
|------|------|
| `accounts` | 列出配置中的所有邮箱账户 |
| `list` | 列出收件箱最新邮件 |
| `scan` | 检测垃圾邮件，写入待删队列 |
| `learned` | 查看自动学习固化的白/黑名单 |
| `spam list` | 查看待删垃圾邮件队列 |
| `spam show <id>` | 查看单封待删邮件完整内容 |
| `spam delete` | 确认并永久删除队列中的垃圾邮件 |
| `spam drop <id>` | 从队列移除（误判，不删邮箱邮件） |
| `spam purge-trusted` | 从队列移除命中白名单的邮件 |
| `delete <uid...>` | 按 UID 直接删除邮件 |
| `delete-spam` | 检测后直接删除（不经待删队列） |

### 常用命令

```bash
# 账户
opencmail accounts
opencmail list -n 50
opencmail list -a 个人126

# 扫描
opencmail scan                    # 每账户最新 batch_size 封
opencmail scan -n 100
opencmail scan --all              # 收件箱全部
opencmail scan --dry-run          # 仅检测，不写队列
opencmail scan --dry-run -o result.json
opencmail scan -a 个人126 --all

# 待删队列
opencmail spam list
opencmail spam show 1
opencmail spam delete -y
opencmail spam delete --id 1 --id 3 -y
opencmail spam drop 1
### 用于新加的白名单后， 移出已标记垃圾邮件中的白名单邮件
opencmail spam purge-trusted

# 学习规则
opencmail learned

# 直接删除
opencmail delete 123456 -a 个人126 -y
opencmail delete-spam --all -y
```

---

## 项目结构

```
opencmail/
├── data/               # 配置说明截图（授权码、收信设置等）
├── opencmail/
│   ├── cli.py          # 命令行入口
│   ├── config.py       # 配置加载
│   ├── detector.py     # 大模型垃圾邮件检测
│   ├── imap_client.py  # IMAP 客户端
│   ├── learned.py      # 自动学习规则
│   ├── logger.py       # 日志
│   ├── prefilter.py    # 预过滤与白名单
│   └── spam_queue.py   # 待删垃圾邮件队列
├── config.example.yaml
└── pyproject.toml
```

### data 目录截图

| 文件名 | 内容 |
|--------|------|
| `网易邮箱授权码和收取邮件配置.png` | 网易：开启 IMAP、新增授权密码、收取全部邮件 |
| `qq邮箱授权码和收取邮件配置.png` | QQ：开启 IMAP、生成授权码、收取全部邮件 |

---

## 注意事项

- 首次使用建议 `opencmail scan --dry-run` 观察判定结果
- 大模型判定并非 100% 准确，删除前请用 `opencmail spam list` 复核
- `spam delete` 与 `delete` 均为永久删除，不可恢复
- `config.yaml` 含授权码与 API Key，请勿提交到 Git
- 日志默认写入 `logs/opencmail-YYYY-MM-DD.log`

## License

MIT
