# ThreatFoxIOC流式加载且关闭后释放

- 状态：已采纳
- 关联约束：INV-025
- 关联坑点：空 —— 无直接关联坑点。

## 背景

`threatfox/full.csv` 可达约 44MB、包含 16 万余条 IOC。旧实现 `ThreatFoxIocStore::load_csv` 用 `read_to_string` 把整份 CSV 读入并长期保存在 `last_text` 供阈值重过滤；每条 `IocEntry` 还重复保存 `ioc` 与 `threat_type` 字符串，域名/哈希键也与条目字符串重复。IDS 启用后服务内存可接近 100MB，关闭 IDS 后 IOC 库仍不释放。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：文件加载用 `BufReader` 逐行流式解析，不保留原文只记录 `source_path`；`IocEntry` 只保存共享 `Arc<str>` 的 `threat_type` 与 `confidence`，map 键即 IOC 值；解析后收缩 HashMap；`IdsService::configure` 关闭 IDS 时调用 `ThreatFoxIocStore::clear` 释放索引与来源 | 去掉 44MB 原文常驻和重复字符串分配，显著降低峰值与常驻内存；关闭 IDS 即释放；文件加载仍保持失败保留旧库语义 | 阈值重过滤时需重新读取 `full.csv`；磁盘文件在两次配置间变化会影响下一次 `reload`；IOC 索引内存仍随条目数增长 |
| B：保留 CSV 原文支持纯内存重过滤 | 阈值调整无需读盘 | 44MB 原文与解析索引同时常驻，内存占用高 |
| C：只把 IOC 加载延后到首次匹配，关闭 IDS 不主动释放 | 改动较小 | 关闭 IDS 仍长期占用数十 MB，不满足低常驻内存目标 |

## 结论与理由

选择 A：文件加载不保留原文、条目压缩为共享威胁类型与置信度、关闭时清空，既消除 44MB 原文常驻又去掉重复字符串与冗余桶容量。内存文本加载 `load_csv_str` 仅供测试/合成快照保留 `last_text`。当 ThreatFox 数据缩小到几 MB、阈值重过滤读盘成为高频瓶颈，或 IOC 索引需要更大规模压缩存储时，应重新评估此决策。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../IDS检测.md](../IDS检测.md)
- 核心文件：`crates/ids/src/ioc.rs:ThreatFoxIocStore`、`crates/ids/src/ioc.rs:CsvParser`、`crates/svc/src/ids_service.rs:IdsService::configure`
