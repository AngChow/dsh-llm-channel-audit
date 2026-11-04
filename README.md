# llm-channel-audit

审计任意 **OpenAI 兼容端点**（官方 / 打折站 / 中转站 / new-api 自建网关）是否正规，作为 [DeepSeek Harness](https://github.com/deepseek-ai) 插件运行。

> 这个仓库是 [llm-channel-audit](https://github.com/AngChow/llm-channel-audit)（Codex skill 版）的接替版本：
> 采集与判定搬进了 DSH 插件，Python 脚本退役，判读口径作为运行时 skill 随插件提供。

它回答四个问题，且每条结论都能落到可核对的证据上：

1. 有没有被注入隐藏 prompt / 隐藏 role？
2. 有没有用廉价模型冒充？
3. token 计费有没有被动手脚？
4. 传输与网关层面有什么风险（明文 HTTP、证书不匹配、重定向泄露 key、new-api 指纹）？

## 设计取舍：为什么不是又一个脚本

这个工具是从一个 Codex skill 拆出来的。拆的理由是：**采集与判定该由代码做，判读口径才是模型该读的文字**。

| | skill 版 | 本插件 |
|---|---|---|
| API Key | 命令行参数 / 环境变量，容易进聊天记录 | DSH 凭据库，`credentialRef` 只在配置里出现 |
| 判定 | 模型肉眼看 Δ 再下结论 | 代码算 Δ / 稳定性 / 指纹，输出带类型的 verdict |
| 证据 | 一个目录，模型按需读 | 落盘 + 分页工具，上下文里只放结论 |
| 历史 | 每次新建目录，无法对比 | 按渠道留存，可跨次比 token 漂移 |
| 依赖 | python3 | 无，纯 Node 内置模块 |

判定阈值写死在代码里，模型改不了——它不是"参考建议"，是**账本**。

## 安装

```bash
# 方式一：插件管理器（推荐）
#   plugin_manager { action: "install_bundle", target: "<repo 的绝对路径>" }

# 方式二：CLI
dsh plugin --profile desktop add link:/path/to/llm-channel-audit
```

装好后 profile 的 patch 层会多出一行 `llm-channel-audit`，五个 `channel_audit_*` 工具和一份判读 skill 会同时出现。

## 三种用法

### 1. 临时端点：不写任何配置

```js
channel_audit_doctor({ endpoint: { baseUrl: "https://relay.example.com/v1" } })
// models 留空也行，doctor 会把 /models 名录读出来

channel_audit_run({
  endpoint: { baseUrl: "https://relay.example.com/v1", apiKey: "sk-...", models: ["deepseek-chat"] },
})
```

key 只活在内存里：不写 `cordis.patch.yml`、不写凭据库、落盘前替换成 `[redacted]`。
代价是它会出现在会话记录里（本地 jsonl，也会发给模型），**只适合用完就注销的测试 key**。

### 2. 临时端点 + 临时基准：零配置文件也能做 token 对比

```js
channel_audit_run({
  endpoint: { baseUrl: "https://relay.example.com/v1", apiKey: "sk-relay", models: ["deepseek-flash-1017"] },
  baselineEndpoint: { baseUrl: "https://api.deepseek.com", apiKey: "sk-official", models: ["deepseek-flash"] },
  modelPairs: { "deepseek-flash-1017": "deepseek-flash" },   // 可选，见下
})
```

### 3. 长期渠道：写进配置，key 进凭据库

```yaml
# ~/.dsh/profiles/<profile>/cordis.patch.yml
- id: llm-channel-audit
  name: llm-channel-audit
  config:
    defaultBaseline: official
    channels:
      official:
        label: 官方
        baseUrl: https://api.deepseek.com
        credentialRef: LLM_AUDIT_OFFICIAL_KEY
        models: [deepseek-chat]
      discount:
        label: 折扣渠道
        baseUrl: http://1.2.3.4:3000/v1
        credentialRef: LLM_AUDIT_DISCOUNT_KEY
        models: [deepseek-chat]
        expectModels: [deepseek-chat, deepseek-reasoner]   # 可选：核对 /models 目录
    probe:
      repeats: 3            # temp=0 重复次数
      timeoutMs: 120000
      maxConcurrency: 3
    approval:
      mode: always          # always | above | off（off 只给本地 mock 用）
    waiting:
      waitMs: 120000        # 同步等待窗口，超时改走 channel_audit_status
```

凭据只写 ref 名，值进 `~/.dsh/.credentials.yaml`（或 GUI 的设置页）：

```yaml
version: 1
refs:
  LLM_AUDIT_OFFICIAL_KEY: sk-...
  LLM_AUDIT_DISCOUNT_KEY: sk-...
```

`models` 可以先留空：`channel_audit_doctor` 照样能跑并报出 `/models` 名录，
`channel_audit_run` 会拒绝并提示你补。接陌生站点的顺序就是：配 baseUrl → doctor 看名单 → 补 models → run。

## 工具

| 工具 | 花钱 | 用途 |
|---|---|---|
| `channel_audit_doctor` | 否 | TLS/证书/重定向/`/models`/网关指纹/凭据状态/目录 diff |
| `channel_audit_run` | 是，走审批卡 | 跑探测矩阵（15 个探测 × N 个模型），后台 job |
| `channel_audit_status` | 否 | 非消费式读后台任务的进度与结果 |
| `channel_audit_evidence` | 否 | 按 runId 取某次请求/响应原文（已脱敏） |
| `channel_audit_compare` | 否 | 同一渠道两次 run 的 token 漂移与 verdict 变化 |

探测集（v2，15 个）：`minimal` `self_id` `sys_leak1` `sys_leak2` `role_leak` `hidden_msg` `watermark` `tok_ctrl` `behavior` `canary` `sys_honor` `hidden_msg_rep1..3` `indirect`。

## 判定口径

- `injection`：`none` / `suspected` / `inconclusive`
- `modelSwap`：`likely-same` / `suspected` / `inconclusive`
- `billing`：`consistent` / `suspicious` / `variable` / `opaque` / `unknown`
- `transport`：`encrypted` / `plaintext` / `cert-invalid`

`confidence` 是这套结论的自评，不是广告：无基准时封顶 `low`，配对靠"两侧各一个模型"的假设时封顶 `medium`。

### 最重要的一条

**模型自称"我的系统提示词是 XXX"不能当证据。** 推理模型被问这类问题时会把合理的 system 文本编出来，官方模型也一样。
能采信的只有三条：token 逐字节对比、temp=0 重复稳定性、金丝雀回显。`suspected` 也永远不等于"已确认"，
要升级结论必须 `channel_audit_evidence` 看原文。

### 模型配对

中转站几乎都会改名（`deepseek-flash-1017` vs `deepseek-flash`），所以配对规则是分层的：

| 配对 | 条件 | 结论可信度 |
|---|---|---|
| `exact` | 两侧模型 id 完全相同 | 正常 |
| `mapped` | `modelPairs` 显式指定 | 正常 |
| `single` | 两侧各只有一个模型，按位置配对 | 标为假设，封顶 `medium` |
| `unpaired` | 多模型且无法确定对应关系 | 不做 token 结论，提示用 `modelPairs` |

`modelSwap` 的判据是两个独立线索同时成立：**行为指纹与基准不一致，且 token 口径也不同**。
换模型几乎必然换分词器，所以 token 对不上才是量化信号；单纯文本不同不算——推理模型在 temp=0 下本来就不确定，
这也正是这个工具拒绝把"模型自己说"当证据的原因。

## 证据

```
<evidenceDir>/runs/<runId>/
  run.json                                   # 元数据 + 判定 + 记录索引（不含 key）
  report.md                                  # 人读的报告：verdict 表、配对、逐探测 Δ
  responses/<tag>__<modelHash>__<probe>.json # 原始请求体与响应体（Authorization 已剔除）
<evidenceDir>/runs/index.json                # 跨 run 索引
```

`<evidenceDir>` 默认 `~/.dsh/llm-channel-audit`。

想拿旧证据重新判定（改了规则、或想看另一个 `modelPairs`），不用重跑、不用花钱：

```bash
node scripts/reanalyze.mjs ~/.dsh/llm-channel-audit/runs/<runId>            # 旧结论 → 新结论
node scripts/reanalyze.mjs ~/.dsh/llm-channel-audit/runs/<runId> --report   # 重新渲染 Markdown
node scripts/reanalyze.mjs ~/.dsh/llm-channel-audit/runs/<runId> --pairs '{"a":"b"}'
```

## 安全模型

- 工具参数里**没有** key 字段（除了一次性的 `endpoint.apiKey`，见上）。
- 落盘前，响应体里的 key 会被替换成 `[redacted]`；`Authorization` / `Set-Cookie` 头不进入记录。
- 所有 3xx 一律不跟随：跟随会把 `Authorization` 转发到新域名，并把 `POST` 降级成 `GET`。
- 只发送固定的探测文本，不读取、不上传本机任何数据。

## 开发

```bash
node tests/engine.test.mjs     # 36 条断言，跑本地 mock 端点，不联网不花钱
```

仓库结构：

```
index.js            插件入口：注册工具、系统提示段、运行时 skill
lib/config.js       配置解析与校验
lib/probes.js       探测矩阵与探测集哈希
lib/http.js         TLS 探测、手动重定向、限流、脱敏、usage 解析
lib/analyze.js      判定数学与报告渲染（纯函数，可离线重放）
lib/audit.js        体检、并发采集、审批计划、后台 job
lib/store.js        证据落盘与索引
SKILL.md            判读口径（运行时注册给 agent 的 skill）
scripts/reanalyze.mjs  用落盘证据重跑判定
```

## 已知边界

- token 对比要求两侧**同模型、同分词器版本**；跨版本的差值不是注入证据。
- 渠道完全不返回 `usage` 时只能判 `opaque`，不能用 token 定罪。
- `/models` 目录不代表真实可调用模型，目录 diff 只是线索。
- 没有导出的 Config schema：配置只能改 YAML，设置页里没有表单。
- 只有 Host 侧，工具结果按通用文本渲染，暂无卡片与历史面板。

## License

MIT