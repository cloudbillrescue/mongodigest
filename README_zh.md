# mongodigest

**零外部依赖、零网络调用、单二进制的 MongoDB 4.4–8.0+ 慢查询日志（JSON Logv2 / `system.profile`）离线法医诊断 CLI。**

[English README](README.md)

传统 `mtools`（`mloginfo`、`mlogfilter`）停留在 MongoDB 4.2 纯文本日志时代，遇到现代 JSON 结构化慢日志直接报错；手搓 `jq` 又无法将参数不同的同类查询归并，碰到几个 GB 的日志还极慢。

`mongodigest` 用纯 Go 标准库流式扫描 GB 级 `.log`、`.log.gz`、`stdin` 与 `system.profile` JSONL 文件，常驻内存可控，自动把查询脱敏归并成 **Query Shape（查询指纹）**，打破“按慢查询条数排序”的误区，按真实代价（CPU、读盘字节、扫描文档数、扫描索引键数）揪出头号杀手，并给出带风险分级的 **ESR 复合索引** 方向。

---

## 核心特性

- **极致零依赖（`go.mod` 零第三方库）：** 100% Go 标准库编写，几分钟就能通读全源码做安全审计。
- **物理零联网（二进制不含 `net/http`）：** 纯本地离线运行，不收集任何遥测，不碰生产数据库凭证。
- **GB 级流式抗 OOM：** 绕过 Go 默认 `64KB` `bufio.Scanner` 限制，遇到包含数千个 ID 的超大 `$in` 单行不会中断报错；自动通过文件头魔数识别 `.gz` 压缩流。
- **强制字面量脱敏：** 所有 ID、字符串、数字、日期与 `$in` 数组在聚合前统一替换为 `?` / `[?]`，导出的报告与 AI Prompt 绝不泄露业务敏感数据。
- **5 条实战 DBA 规则 + 三层风险分级：** `[SAFE]` / `[NEEDS VALIDATION]` / `[HIGH RISK]`。若某集合同时存在高频写入，对读查询加索引的建议会自动提级为 `[HIGH RISK]` 并警告写放大与主从延迟。
- **按小时速率归一化的 `diff`：** 支持对比优化前后两份抓包时长不同的慢日志（自动折算 `/hour` 速率），客观量化优化前后 CPU/读盘/COLLSCAN 的真实降幅。

---

## 1 秒离线体验

无需准备任何线上日志，二进制内置了还原真实生产踩坑模式的合成慢日志样本：

```bash
mongodigest demo
mongodigest demo diff
mongodigest demo --out demo-report.html --export-prompt prompt.md
```

### 效果预览

**终端快筛（`mongodigest demo`）**

![mongodigest 终端演示](assets/demo-terminal.png)

**单文件离线 HTML 诊断报告（`--out demo-report.html`）**

![mongodigest HTML 报告演示](assets/demo-html.png)

---

## 安装

### 通过 `go install`（Go 1.23+）
```bash
go install github.com/cloudbillrescue/mongodigest/cmd/mongodigest@latest
```

### 预编译静态单二进制
前往 [GitHub Releases](https://github.com/cloudbillrescue/mongodigest/releases) 下载对应 `Linux / macOS / Windows`（`amd64 / arm64`）单文件即可运行。

---

## 常用命令

### 分析慢日志（`mongod.log`、`.gz`、`system.profile` 或 `stdin`）
```bash
# 终端快筛（默认按 CPU 排序；若日志无 cpuNanos 自动平滑降级按耗时排序）
mongodigest analyze mongod.log

# 直接分析 .gz 压缩日志并导出可转发给 CTO/团队的单文件离线 HTML 简报
mongodigest analyze mongod.log.gz --out report.html

# 过滤指定库/集合前缀，按读盘字节排序，并导出 4KB 脱敏 AI 诊断 Prompt
mongodigest analyze mongod.log --ns game. --sort read --export-prompt prompt.md

# 从标准输入管道流式读取并输出 JSON 给 jq
zcat mongod.log.gz | mongodigest analyze - --format json | jq '.findings'

# 分析从托管库/Atlas 导出的 system.profile JSONL
mongoexport --uri="$MONGO_URI" -c system.profile --out profile.jsonl
mongodigest analyze profile.jsonl --out profile-report.md
```

### 优化前后对比（`diff`）
```bash
# 自动同时计算总量变化与每小时归一化速率（/hour）变化
mongodigest diff before.log.gz after.log.gz --out diff-report.html
```

---

## `--export-prompt`：安全把 GB 级日志喂给大模型

直接把原始慢日志丢给大模型既塞爆上下文窗口，又容易泄露客户隐私。`--export-prompt` 先在本地用 Go 引擎流式提取出彻底脱敏的 **3–4KB 核心指纹与指标摘要**，再拼好资深 MongoDB DBA 审查提示词，方便你直接粘贴进 Claude / ChatGPT / 本地模型做进一步排障。

---

## 作者与免责声明

本项目由 **Fang He（何方）** 基于 [CloudBillRescue](https://cloudbillrescue.com/zh/database-performance-rescue/) 一线高并发数据库与云成本救火实践开源（真实案例涵盖 452.7 亿文档 `COLLSCAN` 治理、游戏与 SaaS 高并发生产集群调优等）。

*独立开源项目，与 MongoDB, Inc. 无隶属、赞助或背书关系。"MongoDB" 为 MongoDB, Inc. 的注册商标。*

## 开源协议

[MIT](LICENSE)
