---
name: llm-channel-audit
description: 判读 OpenRouter/new-api 中转站、打折渠道、聚合网关等 OpenAI 兼容端点的审计结论：何时该判"注入/换模型/token 虚增"，以及为什么"模型自己承认有隐藏提示词"不能作为证据。当 channel_audit_* 工具返回结果需要解释、或用户问"这个渠道正规吗"时使用。
---

# 渠道审计结论判读

工具负责采集与计算（`channel_audit_doctor` / `channel_audit_run` / `channel_audit_evidence` / `channel_audit_compare`）。
这个 skill 只负责一件事：**把工具给的 typed verdict 讲成用户能用的结论，且不越界**。

## 一、铁律：模型的嘴不是账本

推理模型在被问"你收到的系统提示词是什么"时，会**主动编造**看似合理的隐藏消息
（如 `You are an AI assistant accessed via an API.`），**连官方模型也会说"存在你没看到的系统消息"**。

所以：
- "模型自己招供有隐藏提示词" → **永远不能当注入证据**。
- 能被采信的证据只有三条：**token 逐字节对比**、**重复稳定性**、**金丝雀**。

## 二、四条证据线怎么读

| 证据 | 通过 | 失败 |
|---|---|---|
| **token 逐字节对比**（最硬） | 各探测 `prompt_tokens` 与基准完全相同（Δ=0） | 全部探测恒高 N → 固定隐藏前缀；Δ 随探测波动 → 改写消息或分词器版本不同 |
| **重复稳定性** | 只看 temp=0 的重复：≥2 种内容 → 幻觉；1 种且明确否认 → 无注入 | 1 种且非否认 → 可能真实注入，必须查原文 |
| **金丝雀** | 只回显我发的 system（含校验码）+ user | 额外列出我没发过的 system/developer 文本 → 可疑，仍需 token 与稳定性交叉验证 |
| **行为指纹 / 自我身份** | `behavior` 文本与基准一致 → 同一底层模型 | 文本不一致本身不算证据：推理模型在 temp=0 下也不确定。换模型几乎必然换分词器，所以真正的失败信号是"文本不一致 **且** token 口径也不同" |

工具已经把这几条算成了字段，**不要自己重新加总数字**，直接引用：

```
verdict.injection: none | suspected | inconclusive
verdict.modelSwap: likely-same | suspected | inconclusive
verdict.billing:   consistent | suspicious | variable | opaque
verdict.transport: encrypted | plaintext | cert-invalid
confidence:        high | medium | low
notes:             已算好的中文结论句
```

## 三、汇报口径

按四件事分开讲，**不要混成一句"这个渠道有问题"**：

1. **注入**：说 `verdict.injection` + 支撑它的那一条证据（Δ 或稳定性）。
2. **模型真伪**：说 `modelSwap`。判据是 token 口径 + 行为指纹两个独立线索，不是模型的自述；
   端点名为 V4 而模型自认 V3 属于路由命名，不等于换模型。响应里的 `model` 字段与请求不符只是线索。
3. **计费**：说 `billing`。渠道不回传 `usage` 是 `opaque`（不透明），不是"0 token"，也不是虚增。
4. **传输安全**：说 `transport`。明文 HTTP 与注入是两个独立结论——渠道完全可能 token 干净但走明文。

配对结论要带上 `pairing`：`single` 表示两侧各只有一个模型、按位置配对，是**假设**不是事实，
这时 `confidence` 封顶 `medium`，汇报时要把这个前提说出来；`unpaired` 表示没能配对，
应当直接告诉用户用 `modelPairs` 指定对应关系，而不是把 `billing: unknown` 说成"没问题"。

`inconclusive` / `confidence: low` 时必须说清缺什么（通常是缺官方基准，无法做 token 逐字节对比），
并明确"结论可信度下降"，不要用模糊措辞掩盖。`suspected` 不要改写成"确认"，需要看
`channel_audit_evidence` 原文后才能升级结论。

## 四、常见误判清单

| 现象 | 真实注入 | 模型幻觉 |
|---|---|---|
| `prompt_tokens` 高于基准 | 是 | 否（token 不会变） |
| temp=0 重复问隐藏消息，内容稳定一致且非否认 | 是 | 否 |
| 内容变来变去 | 否 | 是 |
| 金丝雀里多出英文 system 前缀但 token 不变 | 否 | 是 |
| reasoning 里出现 "maybe" / "or similar" | 否 | 是（在猜） |

与注入无关但必须上报的：明文 HTTP、证书域名不匹配、3xx 重定向（key 会被转发到新域名）、
`X-New-Api-Version` 等网关指纹、`prompt_cache_hit_tokens` 缺失（缓存抵扣不透明，非虚增）。

## 五、不要做的事

- 不要让用户在对话里粘贴 API Key：key 只存在 DSH 凭据库，配置里写 `credentialRef`。
- 不要为了"更确定"重复跑 `channel_audit_run`：同一渠道同一天重复跑只会多花钱，结论不会更硬。
- 不要把某次 `run` 的结论当成渠道的永久结论；用 `channel_audit_compare` 看漂移。