# Changelog

## 0.1.0

首个可用版本：把 Codex skill `llm-channel-audit` 拆成"确定性采集在插件里、判读口径在 skill 里"。

### 工具

- `channel_audit_doctor` — 免费体检：TLS/证书、3xx 重定向（拒绝跟随）、`/models` 可用性与目录 diff、网关响应头指纹、凭据状态。
- `channel_audit_run` — 付费矩阵（15 个探测 × N 个模型），后台 job + 进度输出，审计前弹审批卡。
- `channel_audit_status` — 非消费式读进度与结果。
- `channel_audit_evidence` — 从证据目录取原文（请求体、响应头已脱敏）。
- `channel_audit_compare` — 同一探测集两次 run 的 token 漂移与 verdict 变化。

### 两种接入方式

- 配置式：`cordis.patch.yml` 里声明渠道 + `credentialRef`，key 存 DSH 凭据库。
- 临时式：`endpoint: { baseUrl, apiKey, models }`，不写任何文件；`baselineEndpoint` 可同时给基准，实现零配置的 token 对比。

### 判读

- token 对比区分 `consistent` / `fixed-offset` / `variable-offset` / `opaque` / `no-baseline` / `unpaired` / `no-data`。
- 模型配对：显式 `modelPairs` > 同名 > 两侧各一个模型时按位置配对（标为假设，置信度封顶 medium）> 不配对。
- `modelSwap` 需要行为指纹之外的第二个线索（身份口径或响应 `model` 字段不符）才升为 `suspected`。
- 稳定性用 temp=0 重复 3 次判定 `hallucination` / `stable-denial` / `stable-non-denial`。

### 证据

- 落盘结构：`runs/<runId>/{run.json,report.md,responses/*.json}` + `runs/index.json`。
- key 从不落盘：落盘前替换为 `[redacted]`，Authorization 头不进入记录。
- `scripts/reanalyze.mjs` 可用已落盘的原始响应重跑判定，不花一分钱。

### 已知边界

- 没有 Config schema，配置只能改 YAML（设置页里没有表单）。
- 只有 Host 侧，工具结果按通用文本渲染，没有卡片与历史面板。
- token 对比要求两侧同模型、同分词器版本；跨版本差值不是注入证据。