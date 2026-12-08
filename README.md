# NetFlow v9 模板生命周期与记录解析状态机

本项目用 Python 3.8.2（仅标准库）实现一个离线 NetFlow v9 模板缓存和记录解析状态机，专门处理以下故障场景：

- Exporter 重启后复用旧的 Template ID，但字段类型、顺序或长度已经改变。
- 新的 Data Record 先于新 Template 到达；旧采集器仍用旧模板解码，导致端口、IP 和字节数错位。
- 模板晚到、同 ID 模板覆盖、重启导致 sequence/SysUptime 回退、记录截断或缺少字段。

所有 datagram、hex record 和测试字节均为本地离线样本；程序和测试不会发起网络请求。

## 运行测试

在仓库根目录执行：

```bash
python -m unittest
```

也可以显式运行全部测试：

```bash
python -m unittest discover -s tests -v
```

代码使用 Python 3.8 兼容语法和类型标注；在更高版本 Python 上同样可运行。

## 回放离线样本

```bash
python -m netflow_v9.cli samples/events.json --output /tmp/netflow-report.json
python -m netflow_v9.cli samples/events.json
```

也可以使用包入口：

```bash
python -m netflow_v9 samples/events.json
```

高流量 JSONL 可逐行导入，并使用有界聚合报告：

```bash
python -m netflow_v9.cli large-events.jsonl \
  --profile throughput \
  --sample-limit 100 \
  --diagnostic-sample-limit 100 \
  --output report.json
```

`throughput` 模式保留全部无法解析记录、聚合计数、端口分布、端口对流量和模板代际归属；已解析记录只保留有限样本，重复的阻塞/恢复事件合并为带计数和样本 ID 的诊断步骤。默认 `audit` 模式仍保留每条记录的完整字段明细。

仓库内置同时制造模板冲突、sequence 回退和 Exporter 重启的压力验证：

```bash
python tools/stress_validation.py \
  --records 100000 \
  --old-records 1000 \
  --late-records 90000 \
  --profile aggregate \
  --max-rss-mb 256 \
  --max-seconds 20 \
  --max-recovery-seconds 10
```

该命令检查字节总量、端口计数、无法归属记录、生命周期事件顺序、耗时和峰值内存；任一阈值或准确率断言失败时返回非零退出码。

`samples/events.json` 是完整的离线事件样本，包含旧模板、旧记录、重启、重启后模板晚到、布局覆盖、延迟重放、sequence 回退、截断记录、未知模板和 Options Template。

JSON/JSONL 输入支持两种顶层形式：

```json
{"events": [{"type": "template", "...": "..."}]}
```

或直接是事件数组。CLI 也支持 `python -m netflow_v9.cli -` 从标准输入读取 JSON/JSONL。

## 事件模型

每个事件可包含：

- `exporter`：Exporter 地址或稳定标识。
- `source_id`：NetFlow v9 Header 的 Source ID / Observation Domain ID。
- `sequence`、`sys_uptime`、`unix_seconds`：v9 Header 元数据；也可放在 `header` 对象中。
- `type`：`restart`、`template`、`options_template`、`data` 或 `datagram`。
- 模板事件的 `template_id`、`fields`；Options Template 另有 `scope_fields`。
- 数据事件的 `record`（hex 字符串）、`records`（多条记录）或 `payload`（Data FlowSet 载荷）。
- `datagram` 事件可直接提供完整 v9 datagram 的 hex 字符串或字节序列；解析器会按 FlowSet 顺序先应用其中的模板，再解析 Data FlowSet。
- 重启事件可用 `restart_id`/`boot_id` 标识同一次重启；省略 `source_id` 时表示该 Exporter 的全部 Source ID 重启。

模板缓存键为：

```text
(Exporter, Source ID, Template ID)
```

因此同一 Exporter 下不同 Source ID 的同号模板不会互相污染。

## 状态机语义

- 首次见到流时建立 `NEW` 引导状态；旧代模板正常激活。
- 收到显式重启事件，或观测到 `SysUptime` 下降时，进入新的 boot epoch。
- 重启后，旧模板从 active cache 移除并标记为 `quarantined`，但保留在 history 中用于错误诊断。
- 重启后到达的数据若只有旧代模板，状态机不会用旧布局产出统计值；原始字节进入 pending，并生成 `STALE_TEMPLATE_AFTER_RESTART` 错误模板记录，其中包含旧模板会错误解出的端口/字节预览。
- 当前 boot epoch 的新模板到达后，同 ID 旧定义被覆盖；若字段指纹变化，输出 `TEMPLATE_LAYOUT_OVERWRITTEN` 和字段增删改差异。
- 对等待当前模板的记录，模板到达后按新布局重放，并把结果更新为 `late_template`。
- `sequence` 下降会记录为 `sequence_rollback`（uint32 环绕除外）；若下降由重启边界解释，则重置基线而不是误报。
- 记录字节短于模板布局时，已完整的前缀字段仍保留，缺失字段写入 `missing_fields`，记录进入 `unparsable_records`。
- 回放结束仍没有当前模板的记录标记为 `template_missing`；重启前一直未等到模板的旧 pending 记录标记为 `superseded_by_restart`。

## 输出报告

`process_events(events)` 和 CLI 输出同一个 JSON 报告，主要字段：

- `records`：每条输入记录的最终状态、实际使用的模板版本/指纹、字段值、缺失字段、问题和 `attribution` 标记。
- `unparsable_records`：无法完整解析的记录及原因。
- `unattributed_records`：与 `unparsable_records` 相同的显式无法归属记录集合。
- `statistics`：按字段类型累计的字节/包数、端口与协议直方图、端口对流量、按 Exporter/Source ID/boot epoch/模板版本划分的归属计数。
- `record_retention`：报告采用 `full` 还是 `aggregate`，以及保留的样本和诊断上限。
- `wrong_templates`：模板覆盖事件，以及会被旧模板错误解析的记录预览和纠正后字段。
- `recovery_order`：按发生顺序排列的重启、隔离、阻塞、缓存、覆盖、延迟重放和回放完成步骤。
- `sequence_events`：sequence 回退、环绕或重启重置记录。
- `templates`：每个缓存键的 active template 和完整版本历史。
- `stream_states`：每个 `(Exporter, Source ID)` 的 boot epoch、重启次数和序列号水位。
- `summary`：记录数、解析数、失败数、错误模板数和恢复步骤数。

统计只纳入状态为 `parsed` 的记录；截断、模板缺失、重启取代等记录计入 `unattributed_records`，不会混入端口和字节基线。Options Template 的 scope 字段使用独立语义，不会被当作普通 `IN_PKTS` 字段累计。

## 代码结构

- `netflow_v9/fields.py`：常见 v9 字段名、大端整数/IP/MAC 解码、记录切分。
- `netflow_v9/wire.py`：v9 datagram、Template/Options Template/Data FlowSet 解析与离线构造器。
- `netflow_v9/state_machine.py`：模板缓存、boot epoch、pending replay、sequence 判定和报告生成。
- `netflow_v9/statistics.py`：字节/包计数、端口分布、端口对流量和模板代际归属聚合。
- `netflow_v9/event_io.py`：JSON/JSONL 离线事件加载。
- `netflow_v9/cli.py`：命令行回放入口。
- `tools/stress_validation.py`：组合模板冲突、sequence 回退和重启的准确率/吞吐/内存验证。
- `tests/`：字段解码、二进制协议、生命周期场景、CLI 样本回放测试。

## 离线样本声明

本仓库中的 `samples/events.json`、测试内构造的 v9 datagram 和所有 hex/字节样本均为固定离线数据。程序不需要、也不会为解析样本访问网络；RFC 参考仅用于开发时核对协议格式，运行时不依赖外部服务。
