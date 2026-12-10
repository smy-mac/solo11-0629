# bitstuffed-link-frames

供离线链路采集与回放使用的 BLF1 成帧器。输入和输出记录采用 BLR1 封装，帧体中的控制序号、属性区和负载逐字节保留。Python 3.11 标准库即可运行。

## 命令行

在仓库根目录执行。下面的第一条命令生成一个可直接使用的 BLR1 示例。

```sh
work=$(mktemp -d)
python3 -B -c 'import sys; sys.stdout.buffer.write(bytes.fromhex("424c523107000000010101000001ff"))' > "$work/in.blr"
python3 -B -m bitstuffed_link_frames encode "$work/in.blr" --output "$work/capture.blf"
python3 -B -m bitstuffed_link_frames decode "$work/capture.blf" --output "$work/out.blr"
cmp "$work/in.blr" "$work/out.blr"
cat "$work/capture.blf" | python3 -B -m bitstuffed_link_frames verify -
cat "$work/capture.blf" | python3 -B -m bitstuffed_link_frames decode - --recover --output "$work/recovered.blr"
```

对实际损坏采集加 `--recover`。解码及验证在 stdout 返回一行 JSON，含 `lossy`、交付帧数 `recovered_frames`、错误分类 `errors`、`first_error`、空闲串数 `idle_runs`、有效位数 `valid_bits`、扫描位数 `scanned_bits` 和 `output`。`output` 包含完整 BLR1 流的 `records`、`bytes` 和 `sha256`，`verify` 也计算这些值。编码返回有效位数、填充位数及原 BLR1 摘要。失败时 stderr 发出诊断 JSON，退出码为 1。命令解析错误退出码为 2。编码和解码都需要输出文件路径，目标可以事先不存在。

## Python 接口

```python
from bitstuffed_link_frames import Decoder, Limits

session = Decoder(recover=True, limits=Limits(queue=2, seconds=10))
# packet 是 bytes，来源可以是一次短读。起点与位数只引用本次 packet。
def consume(packet, start, count):
    while count:
        progress = session.feed(packet, start, count)
        start += progress.consumed
        count -= progress.consumed
        yield from session.drain()
```

调用方在真实 EOF 后调用 `session.finish()`，取出剩余帧及 `session.diagnostics()`。会话支持任意位切片，完整帧以不可变 `bytes` 交付。`Progress.reason` 可为 `input`、`queue`、`work` 或 `closures`，分别表示输入切片已消费、开始消费下一位前队列已满、达到单位调用位数或闭合校验上限。排空后继续提交原块未消费片段。失败后可取走此前已独立验证的帧，再调用 `reset()` 开启会话。`reset()` 重新开始绝对期限，支持传入更早的单调时钟截止值。单实例禁止重入，独立实例可以交错执行。

`encode_records(source, sink)` 使用 `source.read(n)` 读取 BLR1，向同步回调 `sink(bytes)` 发送按字节打包的线路数据，返回包含 `valid_bits` 的摘要。调用方可据此写 BLF1 头。`decode_capture(source, sink=None)` 接收完整 BLF1，向可选同步回调写 BLR1。输入可短读，返回空字节表示 EOF。回调返回完整写入长度或 `None`。直接流式调用可能在后续出错前交付部分输出，文件事务语义由 CLI 提供。API 接受收紧后的 `Limits`。

## 增量交接（BLF1 handoff）

设备采集可在任意字节处暂停供数：暂停时 BLR1 中可能已有下一条记录的一部分。`bitstuffed_link_frames.handoff` 在不结束采集、不要求输入回读的前提下，把“截至当前已完整收到并通过校验的记录”即时打包成一份或多份独立 BLF1 v1；每份都是普通 BLF1 文件，可直接用现有 `verify` 与严格 `decode` 消费，完整文件长度（含 12 字节头和最后一个打包字节）不超过 21,000 字节，记录不跨文件。打包采用确定性贪心装填：同一输入、同一请求字节位置下，改变供数切片（逐字节、任意切块）不会改变交付边界或字节。

```python
from bitstuffed_link_frames import HandoffSender, HandoffReceiver, concat_blr

sender = HandoffSender()          # 默认每文件上限 HANDOFF_FILE_CAP = 21000
sender.feed(blob_chunk)           # BLR1 字节流，可在任意字节切开
files = sender.deliver()          # 暂停点：返回当前全部完整记录的 BLF1 列表
assert sender.deliver() == []     # 没有新完整记录时重复请求不产生空文件
sender.feed(more_chunks)          # 第九条记录的剩余部分在此继续
files = sender.finish()           # 正常结束：交付尚未送出的完整记录

receiver = HandoffReceiver()      # 同一接收端可连续接收多份交接
for chunk in handoff_file_chunks: # 调用方知道本份起止，分块提供
    receiver.feed(chunk)
delivery = receiver.end()         # 单独确认本份结束并通过现有严格校验
delivery.blr                      # 本份完整标准 BLR1（帧体与顺序逐字节一致）
delivery.records                  # 本份记录数；另有 valid_bits/sha256/file_bytes
# 拒绝后 end() 已清空本份暂存并保留 receiver.last_error，可在同一接收端重送
combined = concat_blr(d1.blr, d2.blr)  # 把多次成功交付按收到顺序拼成一个 BLR1
```

发送端在记录完整时即按现有 `validate_body` 校验；非法记录、`finish()` 时的残缺记录、或合法记录单独编码也超过 21,000 字节时抛出 `CodecError`（类别分别沿用 `attribute_*`/`body_length` 等、`truncated`、新类别 `handoff_record_limit`，偏移为相对 BLR1 起点的零基字节）。此前 `deliver()` 已返回的文件是独立字节，仍可正常校验消费。

接收端只有在 `end()` 确认本份结束后才运行严格 `decode_capture`；即使声明的有效位已全部到达，也不会提前排除尾随字节。超长交接（实际喂入超过 21,000，`handoff_oversize`，偏移为首个越界字节 21000）、超限声明（`handoff_declaration`，偏移 4 字节）、截断（`truncated`）、非零尾补位（`padding`）、尾随字节（`trailing`）或非法帧（`crc`/`attribute_*`/…）拒绝整份，同份此前已通过校验的前置帧不会交给回放程序。外层诊断的 `offset` 是相对本份文件开头的零基字节偏移（`unit: "byte"`），线路/帧错误是相对首个有效线路位的零基位偏移（`unit: "bit"`，定位在闭合旗标首位）。拒绝后可在同一接收端重新送入该交接；此前成功交付的记录不撤回、不重复。两端只保留当前单份交接（≤21,000 字节）、当前一条 v1 记录（受 `Limits` 单帧限额约束）和本份解码出的 BLR1，不在内存或磁盘累积整场采集或已交付正文。

容量回归（两名 fork 工作进程 × 各自低填充/全 `ff`/随机载荷输入，种子 67193，每份 16 条、每条负载 4096 字节；每份送完前 8 条及第 9 条长度字段前两字节后暂停交付，再恢复到正常结束；预热一轮后新会话实测三轮）由 `tools/verify_handoff.py` 执行，报告保留各正式轮次完整交接文件最大字节数与两段交付份数最大值，并以独立参考向量逐份核对有效线路位、帧体字节和顺序：

```sh
reports=$(mktemp -d)
python3 -B tools/verify_handoff.py --report-dir "$reports"
```

`tests/test_handoff.py` 随 `python3 -B -m unittest discover -s tests` 自动执行，覆盖切片不变性、暂停恰好 8 条、拒绝—重送、两次成功交付合并后经原 `encode`/严格 `decode` 往返以及各类失败诊断。

## 原子发布和期限

输出父目录须由调用方控制，源文件在读取期间须稳定。合作进程使用父目录中按目标名称编码的私有目录及非阻塞排他锁，忙时退出。受控目录保留为后续锁的稳定身份。持锁者只回收同一私有目录内符合所有权与文件类型约束的暂存。输出拒绝符号链接、非普通文件及与打开输入同身份的文件。

编码在私有暂存中回填 BLF1 位数，再经正式严格解码核对 BLR1 总长、计数及 SHA-256。解码在外层 EOF 和会话校验结束后读回待发布的 BLR1，核对长度和 SHA-256。同步暂存文件后以同一文件系统原子替换目标，再同步目标父目录与暂存目录。替换前退出或被强杀时旧目标保持原样，重跑会回收暂存并从源重建。替换后同步目录出错报告 `commit_uncertain`。检查目标是否存在，并用 `verify` 的 BLR1 摘要或直接对 BLR1 求 SHA-256 与预期核对。此顺序依赖本地文件系统的 `flock`、原子 `rename` 和 `fsync` 语义。

操作默认共用 60 秒单调绝对期限，包含编码、核验及发布准备。stdin 管道的等待受剩余期限约束。文件系统调用和用户同步回调可能阻塞在进程内，测试与基线由外部监督器设置硬期限并回收 PID。

## 离线验收

```sh
python3 -B -m unittest discover -s tests
reports=$(mktemp -d)
python3 -B tools/verify_baseline.py --report-dir "$reports"
handoff_reports=$(mktemp -d)
python3 -B tools/verify_handoff.py --report-dir "$handoff_reports"
```

基线使用两名直接派生的工作进程，跑一轮预热和三轮实测。每轮输入四种采集各两份，独立参考读回在计时外执行。报告嵌入完整测试日志，另在指定目录保留原始 stdout、stderr、退出状态、报告及 SHA-256。RSS 取六个实测工作 PID 中最大的 `wait4` 生命周期峰值，经内核单位归一到 KiB。报告保留运行平台和实际可见的限制，作者机和目标 Runner 的结果应分别保存。

增量交接容量回归同样使用两名直接派生的工作进程，各跑低填充、全 `ff`、随机三种 BLR1（种子 67193），一轮预热加三轮实测；`report.json` 的 `acceptance` 给出正式轮次完整交接文件最大字节数（上限 21,000）、暂停段与恢复段各自的最大交付份数（上限 2）、暂停时回放恰好收到前八条以及独立参考字节对照是否全部成立。

[线路、诊断和资源边界](SPEC-v1.md)
