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

## 不确定位解析（resolve）

采集器能确定帧边界、却拿不准帧内个别线路位时，`resolve` 接收当时保存的 BLF1 采集和一份位置清单两份普通文件，把能唯一确定的记录按原线路顺序发布为标准 BLR1：

```sh
python3 -B -m bitstuffed_link_frames resolve capture.blf manifest.txt --output out.blr
```

清单是普通文本，每帧一行：行首为该帧结束旗标首位的零基位位置，随后是最多四个不确定位位置，单个空格分隔，各自递增，末行以换行结束。所有位置从 BLF1 第一个有效线路位起按零基计数。首枚旗标固定在第 0 位，相邻帧共用恰好八位旗标，最后一枚旗标结束须恰好到达有效位数。零位采集配空清单（空文件）合法。清单不得漏报帧边界、重复标记位置，或把旗标位及尾补位列为不确定；所列旗标必须与采集的实际位值相符，否则按边界错误处理。

每个不确定位按 0/1 两可处理，文件里暂存的值没有优先权，其余有效位保持原样。只有当两个已知边界间能确定恰好一种符合 v1 的单帧内容时才交付该帧的原样帧体；候选中多出的旗标、空闲或断帧都不算单帧通过，CRC 一致但填充、长度或属性结构错误同样不能交付。每帧有八次候选验收额度，提交一个完整位值组合接受 v1 验收即计一次，能成组确定不成立的组合不计费。至多三个不确定位的帧必有确定结论；四个位的帧在额度内无法判定时报告未决，不会把先找到的合格帧当成唯一结果。未交付帧不影响后面的帧。

stdout 返回一行 JSON：`frames`、`delivered_frames`、`acceptances`（各帧候选验收次数）、`undelivered`（每个未交付帧的 `flag` 结束旗标位置、`reason`（`no_solution` 无解 / `multiple_solutions` 多解 / `undecided` 额度内未决）及该帧 `acceptances`）、`valid_bits` 和 `output`（已发布 BLR1 的 `records`、`bytes`、`sha256`）。已确定记录始终按原线路顺序写入 `output`。外层截断、非零尾补位、尾随字节、清单格式或边界错误、全局限额或期限耗尽均使整次操作失败，stderr 发出诊断 JSON，退出码为 1。目标与任一输入为同一文件时拒绝；发布沿用其他命令的同目标互斥与原子替换语义。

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

## 原子发布和期限

输出父目录须由调用方控制，源文件在读取期间须稳定。合作进程使用父目录中按目标名称编码的私有目录及非阻塞排他锁，忙时退出。受控目录保留为后续锁的稳定身份。持锁者只回收同一私有目录内符合所有权与文件类型约束的暂存。输出拒绝符号链接、非普通文件及与打开输入同身份的文件。

编码在私有暂存中回填 BLF1 位数，再经正式严格解码核对 BLR1 总长、计数及 SHA-256。解码在外层 EOF 和会话校验结束后读回待发布的 BLR1，核对长度和 SHA-256。同步暂存文件后以同一文件系统原子替换目标，再同步目标父目录与暂存目录。替换前退出或被强杀时旧目标保持原样，重跑会回收暂存并从源重建。替换后同步目录出错报告 `commit_uncertain`。检查目标是否存在，并用 `verify` 的 BLR1 摘要或直接对 BLR1 求 SHA-256 与预期核对。此顺序依赖本地文件系统的 `flock`、原子 `rename` 和 `fsync` 语义。

操作默认共用 60 秒单调绝对期限，包含编码、核验及发布准备。stdin 管道的等待受剩余期限约束。文件系统调用和用户同步回调可能阻塞在进程内，测试与基线由外部监督器设置硬期限并回收 PID。

## 离线验收

```sh
python3 -B -m unittest discover -s tests
reports=$(mktemp -d)
python3 -B tools/verify_baseline.py --report-dir "$reports"
```

基线使用两名直接派生的工作进程，跑一轮预热和三轮实测。每轮输入四种采集各两份，独立参考读回在计时外执行。报告嵌入完整测试日志，另在指定目录保留原始 stdout、stderr、退出状态、报告及 SHA-256。RSS 取六个实测工作 PID 中最大的 `wait4` 生命周期峰值，经内核单位归一到 KiB。报告保留运行平台和实际可见的限制，作者机和目标 Runner 的结果应分别保存。

[线路、诊断和资源边界](SPEC-v1.md)
