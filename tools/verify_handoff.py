"""Capacity regression for the incremental BLF1 handoff sender/receiver.

Mirrors the offline baseline harness (two directly forked worker processes,
one warm-up round and three measured rounds with fresh sessions) but exercises
the handoff capability:

* the two workers use the frozen mixed-baseline BLR1 inputs
  (seed 67193; low-fill / all-``ff`` / random payload; 16 records of 4096
  payload bytes each; workers 0 and 1 keep their own address/seed streams);
* each input is supplied as: first 8 complete records plus the first two
  bytes of the 9th record's u32 length field, then ``HandoffSender.deliver``
  (the pause); the produced files are fed chunk-by-chunk to one
  ``HandoffReceiver`` per session with explicit ``end`` confirmations;
* supply then resumes for the remaining bytes and ``finish`` delivers the
  last 8 records;
* every complete handoff file is checked against the independent reference
  oracle (valid line bits, stuffed bits, frame bodies, order and the exact
  BLF1 bytes), and the receiver's BLR1 is compared record-for-record with the
  sender input.

The report records the maximum complete handoff file byte count and the
maximum number of files delivered in each of the two pause/resume segments
across the formal rounds.  The acceptance limits are 21,000 bytes per file and
at most two files per segment; pause availability (replay sees exactly the
first eight records) and all byte comparisons are asserted in every round.

Run::

    python3 -B tools/verify_handoff.py --report-dir <empty-dir>

Exit status is 0 only when the full regression passes.
"""
import argparse
import json
import os
from pathlib import Path
import random
import select
import signal
import statistics
import subprocess
import sys
import tempfile
from time import monotonic, sleep
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'tools'))

import bitstuffed_link_frames as codec
from bitstuffed_link_frames import CodecError
from bitstuffed_link_frames.handoff import (HANDOFF_FILE_CAP, HandoffReceiver,
                                           HandoffSender)
import reference as ref
import verify_baseline as vb

PYTHON = sys.executable or os.readlink('/proc/self/exe')
SEED = vb.SEED
KINDS = ('low', 'ff', 'random')
WORKERS = 2
WARMUP_ROUNDS = 1
MEASURED_ROUNDS = 3
ROUNDS = WARMUP_ROUNDS + MEASURED_ROUNDS  # index 0 is the warm-up
PAUSE_AFTER = 8
PAUSE_LENGTH_BYTES = 2
SEGMENT_FILE_LIMIT = 2
TARGET = dict(cpus=2, memory_mib=2048, pids=128)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return vb.sha(data)


def build_input(worker, kind):
    """Frozen baseline input for worker in {0,1}, kind index 0..2."""
    return vb.input_bytes(worker, kind)


def pause_position(data):
    """Byte offset after the first 8 records and 2 bytes of record 9 length."""
    at = 4  # BLR1 magic
    first_size = None
    for index in range(PAUSE_AFTER):
        size = int.from_bytes(data[at:at + 4], 'little')
        if index == 0:
            first_size = size
        at += 4 + size
    ninth_at = at
    ninth_size = int.from_bytes(data[at:at + 4], 'little')
    return ninth_at + PAUSE_LENGTH_BYTES, ninth_at, ninth_size, first_size


def chunk_sizes(total, plan, seed):
    """Deterministic chunk-length plan summing exactly to ``total``."""
    if total == 0:
        return []
    if plan == 'bulk':
        return [total]
    if plan == 'byte':
        return [1] * total
    if plan == 'mixed':
        rng = random.Random(seed)
        steps = (1, 2, 3, 5, 7, 13, 31, 64, 257, 1024, 4096)
        sizes = []
        pos = 0
        while pos < total:
            size = min(rng.choice(steps), total - pos)
            sizes.append(size)
            pos += size
        return sizes
    raise ValueError(plan)


def feed_sender_plan(data, pause_pos, plan, seed):
    """Run one sender through the mandated pause/resume with a slice plan."""
    sender = HandoffSender()
    pos = 0
    for size in chunk_sizes(pause_pos, plan, seed):
        sender.feed(data[pos:pos + size])
        pos += size
    require(pos == pause_pos, 'pause prefix slicing did not cover pause position')
    pre = sender.deliver()
    # A repeated request with no new complete record must not make a file.
    require(sender.deliver() == [], 'empty delivery produced on repeated request')
    pos = pause_pos
    for size in chunk_sizes(len(data) - pause_pos, plan, seed + 7919):
        sender.feed(data[pos:pos + size])
        pos += size
    require(pos == len(data), 'resume slicing did not cover the stream')
    post = sender.finish()
    return pre, post


def feed_receiver_chunked(receiver, file_bytes, seed):
    """Feed one complete handoff file with deterministic arbitrary cuts."""
    pos = 0
    for size in chunk_sizes(len(file_bytes), 'mixed', seed):
        receiver.feed(file_bytes[pos:pos + size])
        pos += size
    require(pos == len(file_bytes), 'receiver chunk plan lost bytes')


def verify_file_reference(file_bytes, receiver_bodies):
    """Independent oracle checks for one delivered BLF1 file."""
    require(file_bytes[:4] == b'BLF1', 'delivered file lacks BLF1 magic')
    bits = int.from_bytes(file_bytes[4:12], 'little')
    packed = (bits + 7) // 8
    require(len(file_bytes) == 12 + packed, 'file length disagrees with bit_count')
    require(len(file_bytes) <= HANDOFF_FILE_CAP, 'handoff file exceeds slot capacity')
    line = ref.line_of(file_bytes)  # also asserts zero tail padding and EOF shape
    require(len(line) == bits, 'reference valid-bit count mismatch')
    independent = ref.interpret(file_bytes)
    require(independent == receiver_bodies, 'receiver BLR1 bodies differ from reference')
    require(ref.capture(ref.wire(independent)) == file_bytes,
            'independent reference rebuild differs byte-for-byte')
    return dict(file_bytes=len(file_bytes), valid_bits=bits, records=len(independent),
                sha256=sha(file_bytes))


def run_scenario(worker, kind, round_index=0):
    """Execute the full pause/resume handoff scenario for one input."""
    data = build_input(worker, kind)
    bodies = ref.read_records(data)
    require(len(bodies) == vb.FRAMES, 'workload must contain 16 records')
    require(all(body for body in bodies), 'empty frame body in workload')

    pause_pos, ninth_at, ninth_size, first_size = pause_position(data)
    expected_pause = 4 + PAUSE_AFTER * (4 + first_size) + PAUSE_LENGTH_BYTES
    require(pause_pos == expected_pause, 'pause position arithmetic mismatch')
    require(data[ninth_at:ninth_at + PAUSE_LENGTH_BYTES] ==
            ninth_size.to_bytes(4, 'little')[:PAUSE_LENGTH_BYTES],
            'pause point is not inside the 9th length field')

    seed = SEED + worker * 100 + kind * 17 + round_index * 1009
    pre, post = feed_sender_plan(data, pause_pos, 'mixed', seed)

    # Slicing invariance: bulk and byte-at-a-time supply must yield exactly
    # the same delivery boundaries and bytes at the same request position.
    pre_bulk, post_bulk = feed_sender_plan(data, pause_pos, 'bulk', seed)
    pre_byte, post_byte = feed_sender_plan(data, pause_pos, 'byte', seed)
    require(pre_bulk == pre and post_bulk == post, 'bulk slicing changed delivery')
    require(pre_byte == pre and post_byte == post, 'byte slicing changed delivery')

    require(pre and post, 'each segment must deliver at least one file')
    require(len(pre) <= SEGMENT_FILE_LIMIT, 'pause segment delivered more than two files')
    require(len(post) <= SEGMENT_FILE_LIMIT, 'resume segment delivered more than two files')
    require(all(len(f) >= 12 for f in pre + post), 'empty handoff file emitted')

    # One receiver session per worker/kind/round across all handoffs.
    receiver = HandoffReceiver()
    replay_bodies = []
    file_evidence = []
    segment_evidence = []
    for segment_name, files, expected in (
            ('pause', pre, bodies[:PAUSE_AFTER]),
            ('resume', post, bodies[PAUSE_AFTER:])):
        segment_bodies = []
        for file_index, file_bytes in enumerate(files):
            feed_receiver_chunked(receiver, file_bytes, seed + file_index * 31 + 1)
            delivery = receiver.end()
            receiver_bodies = ref.read_records(delivery.blr)
            require(delivery.blr == ref.records(receiver_bodies),
                    'receiver BLR1 wrapper mismatch')
            evidence = verify_file_reference(file_bytes, receiver_bodies)
            evidence.update(segment=segment_name, index=file_index,
                            blr_sha256=delivery.sha256, blr_bytes=delivery.blr_bytes)
            file_evidence.append(evidence)
            segment_bodies.extend(receiver_bodies)
        require(segment_bodies == expected,
                f'{segment_name} segment record set/order mismatch for worker {worker} kind {kind}')
        segment_evidence.append(dict(segment=segment_name, files=len(files),
                                      sizes=[len(f) for f in files],
                                      records=len(segment_bodies)))
        if segment_name == 'pause':
            # At the pause the replay view must be exactly the first eight.
            require(replay_bodies == [], 'replay view leaked before pause check')
            require(segment_bodies == bodies[:PAUSE_AFTER], 'pause availability mismatch')
        replay_bodies.extend(segment_bodies)

    require(replay_bodies == bodies, 'cumulative replay order/content mismatch')
    require(receiver.delivered_records == vb.FRAMES, 'receiver record count mismatch')
    require(receiver.delivered_handoffs == len(pre) + len(post), 'handoff count mismatch')

    return dict(worker=worker, kind=KINDS[kind], round=round_index,
                input_sha256=sha(data), input_bytes=len(data),
                pause_position=pause_pos, ninth_length=ninth_size,
                pre_files=len(pre), post_files=len(post),
                pre_sizes=[len(f) for f in pre], post_sizes=[len(f) for f in post],
                max_file_bytes=max(len(f) for f in pre + post),
                max_pre_bytes=max(map(len, pre)), max_post_bytes=max(map(len, post)),
                files=file_evidence, segments=segment_evidence,
                slice_invariant=True, pause_records=PAUSE_AFTER, passed=True)


def worker_job(logs, worker, ready, gate, round_index):
    stdout, stderr = logs / f'{worker}.stdout', logs / f'{worker}.stderr'
    for name, fd in ((stdout, 1), (stderr, 2)):
        capture_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.dup2(capture_fd, fd)
        os.close(capture_fd)
    try:
        os.write(ready, b'R')
        os.close(ready)
        require(os.read(gate, 1) == b'', 'invalid barrier release')
        os.close(gate)
        scenarios = [run_scenario(worker, kind, round_index=round_index)
                     for kind in range(len(KINDS))]
        completed = monotonic()
        print(json.dumps(dict(pid=os.getpid(), completed=completed, scenarios=scenarios)),
              flush=True)
        os._exit(0)
    except BaseException:
        traceback.print_exc()
        sys.stderr.flush()
        os._exit(1)


def kill(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_round(directory, logs, deadline, round_index):
    logs.mkdir(parents=True, exist_ok=True)
    ready_r, ready_w = os.pipe()
    gate_r, gate_w = os.pipe()
    active = {}
    statuses = {}
    try:
        for worker in range(WORKERS):
            pid = os.fork()
            if pid == 0:
                os.close(ready_r)
                os.close(gate_w)
                worker_job(logs, worker, ready_w, gate_r, round_index)
                os._exit(1)
            active[pid] = worker
        os.close(ready_w)
        ready_w = None
        os.close(gate_r)
        gate_r = None
        ready = b''
        while len(ready) < WORKERS:
            require(select.select([ready_r], [], [], max(0, deadline - monotonic()))[0],
                    'worker barrier timed out')
            batch = os.read(ready_r, WORKERS - len(ready))
            require(batch, 'worker closed barrier before starting')
            ready += batch
        require(ready == b'RR', 'unexpected barrier data')
        start = monotonic()
        os.close(gate_w)
        gate_w = None
        while active:
            require(monotonic() < deadline, 'handoff round timed out')
            for pid in tuple(active):
                got, status, usage = os.wait4(pid, os.WNOHANG)
                if got:
                    worker = active.pop(pid)
                    statuses[worker] = dict(pid=pid, exit=os.waitstatus_to_exitcode(status),
                                           ru_maxrss=usage.ru_maxrss)
                    require(statuses[worker]['exit'] == 0,
                            f'worker {worker} failed: see {logs / f"{worker}.stderr"}')
            if active:
                sleep(0.01)
    finally:
        for pid in active:
            kill(pid)
        for pid, worker in active.items():
            _, status, usage = os.wait4(pid, 0)
            statuses[worker] = dict(pid=pid, exit=os.waitstatus_to_exitcode(status),
                                    ru_maxrss=usage.ru_maxrss)
        for fd in (ready_r, ready_w, gate_r, gate_w):
            if fd is not None:
                os.close(fd)
    workers = [json.loads((logs / f'{i}.stdout').read_text()) for i in range(WORKERS)]
    for index, worker in enumerate(workers):
        require(worker['pid'] == statuses[index]['pid'], 'worker PID mismatch')
        for scenario in worker['scenarios']:
            scenario['round'] = round_index
    elapsed = monotonic() - start
    return dict(index=round_index, warmup=round_index == 0, seconds=elapsed,
                statuses=statuses, workers=workers)


def run_unittest(logs, evidence):
    command = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
    evidence['command'] = command
    with (logs / 'tests.stdout').open('wb') as out, (logs / 'tests.stderr').open('wb') as err:
        child = subprocess.Popen(command, cwd=ROOT, stdout=out, stderr=err,
                                 start_new_session=True)
        try:
            evidence['exit'] = child.wait(timeout=180)
        finally:
            if child.returncode is None:
                os.killpg(child.pid, signal.SIGKILL)
                evidence['exit'] = child.wait()
    require(evidence['exit'] == 0, 'unittest regression failed')


def read_cgroup(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return 'unknown'


def environment_summary():
    cpu_max = read_cgroup('/sys/fs/cgroup/cpu.max')
    memory_max = read_cgroup('/sys/fs/cgroup/memory.max')
    pids_max = read_cgroup('/sys/fs/cgroup/pids.max')
    cpus = None
    if cpu_max not in ('unknown', 'max') and ' ' in cpu_max:
        quota, period = cpu_max.split()
        if quota != 'max' and int(period) > 0:
            cpus = int(quota) / int(period)
    memory_mib = None
    if memory_max not in ('unknown', 'max'):
        memory_mib = int(memory_max) / (1024 ** 2)
    pids = None
    if pids_max != 'unknown':
        pids = int(pids_max)
    matches = dict(cpus=(cpus == TARGET['cpus']),
                   memory_mib=(memory_mib == TARGET['memory_mib']),
                   pids=(pids == TARGET['pids']))
    return dict(platform=vb.environment(), cgroup=dict(cpu_max=cpu_max, memory_max=memory_max,
                                                     pids_max=pids_max),
                observed=dict(cpu_quota_cores=cpus, memory_max_mib=memory_mib, pids_max=pids),
                target=TARGET, target_environment_matches=matches,
                affinity_cpus=len(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else None)


def timed_out(_signal, _frame):
    raise TimeoutError('handoff capacity hard deadline reached')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    logs = args.report_dir.resolve() if args.report_dir else Path(tempfile.mkdtemp(prefix='blf-handoff-report-'))
    if args.report_dir:
        require(not logs.is_relative_to(ROOT), 'report directory must be outside source')
        logs.mkdir(parents=True, exist_ok=True)
        require(not any(logs.iterdir()), 'report directory must be empty')
    deadline = monotonic() + 600
    env = environment_summary()
    report = dict(kind='handoff-capacity-v1', environment=env,
                  command=[PYTHON, '-B', 'tools/verify_handoff.py', *sys.argv[1:]],
                  workload=dict(seed=SEED, workers=WORKERS, kinds=list(KINDS),
                                frames_per_input=vb.FRAMES, payload_bytes=vb.PAYLOAD,
                                pause_after_records=PAUSE_AFTER,
                                pause_partial_length_bytes=PAUSE_LENGTH_BYTES,
                                warmup_rounds=WARMUP_ROUNDS,
                                measured_rounds=MEASURED_ROUNDS,
                                file_cap_bytes=HANDOFF_FILE_CAP,
                                segment_file_limit=SEGMENT_FILE_LIMIT),
                  tests={}, rounds=[], acceptance={}, checks=[])
    failed = True
    signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(600)
    try:
        require(Path(codec.__file__).resolve().is_relative_to(ROOT), 'wrong production module imported')
        modules = sorted((ROOT / 'bitstuffed_link_frames').glob('*.py'))
        for module in modules:
            compile(module.read_bytes(), str(module), 'exec')
        report['checks'].append(dict(name='handoff modules compile and import from source', passed=True))
        env_match = env['target_environment_matches']
        report['checks'].append(dict(
            name='offline target environment is 2 CPU / 2048 MiB / 128 PID',
            passed=all(env_match.values()), detail=env_match, observed=env['observed']))
        run_unittest(logs, report['tests'])
        report['checks'].append(dict(name='offline unittest suite (including test_handoff)', passed=True))
        with tempfile.TemporaryDirectory(prefix='blf-handoff-workload-') as root:
            root_path = Path(root)
            for index in range(ROUNDS):
                entry = run_round(root_path / f'round-{index}', logs / f'round-{index}',
                                  deadline, index)
                report['rounds'].append(entry)
        report['checks'].append(dict(name='two workers x three inputs x warmup+3 rounds verified',
                                     passed=True))

        measured = report['rounds'][1:]
        scenarios = [s for entry in measured for worker in entry['workers']
                     for s in worker['scenarios']]
        require(len(scenarios) == WORKERS * len(KINDS) * MEASURED_ROUNDS, 'incomplete scenario count')
        max_file_bytes = max(s['max_file_bytes'] for s in scenarios)
        max_pre_files = max(s['pre_files'] for s in scenarios)
        max_post_files = max(s['post_files'] for s in scenarios)
        max_pre_bytes = max(s['max_pre_bytes'] for s in scenarios)
        max_post_bytes = max(s['max_post_bytes'] for s in scenarios)
        rss = [status['ru_maxrss'] / (1024 if sys.platform == 'Darwin' else 1)
               for entry in measured for status in entry['statuses'].values()]
        acceptance = dict(
            max_complete_file_bytes=max_file_bytes,
            file_cap_bytes=HANDOFF_FILE_CAP,
            file_cap_ok=max_file_bytes <= HANDOFF_FILE_CAP,
            max_pause_segment_files=max_pre_files,
            max_resume_segment_files=max_post_files,
            segment_file_limit=SEGMENT_FILE_LIMIT,
            segment_limits_ok=(max_pre_files <= SEGMENT_FILE_LIMIT and
                               max_post_files <= SEGMENT_FILE_LIMIT),
            max_pause_file_bytes=max_pre_bytes,
            max_resume_file_bytes=max_post_bytes,
            pause_availability_ok=all(s['pause_records'] == PAUSE_AFTER and
                                     s['slice_invariant'] for s in scenarios),
            byte_comparison_ok=all(all(f['sha256'] for f in s['files']) for s in scenarios),
            scenario_count=len(scenarios),
            peak_worker_rss_kib=max(rss),
            target_environment=env['target_environment_matches'])
        acceptance['all_ok'] = bool(acceptance['file_cap_ok'] and
                                    acceptance['segment_limits_ok'] and
                                    acceptance['pause_availability_ok'] and
                                    acceptance['byte_comparison_ok'])
        report['acceptance'] = acceptance
        report['measurements'] = [
            dict(name='max_complete_handoff_file_bytes', value=max_file_bytes, unit='byte',
                 limit=HANDOFF_FILE_CAP),
            dict(name='max_pause_segment_files', value=max_pre_files, unit='files',
                 limit=SEGMENT_FILE_LIMIT),
            dict(name='max_resume_segment_files', value=max_post_files, unit='files',
                 limit=SEGMENT_FILE_LIMIT),
            dict(name='peak_worker_rss', value=max(rss), unit='KiB')]
        require(acceptance['all_ok'], 'capacity acceptance bounds failed')
        failed = False
    except Exception as error:
        report['checks'].append(dict(name='handoff capacity regression completed', passed=False))
        report['failure'] = repr(error)
        report['traceback'] = traceback.format_exc()
        sys.stderr.write(report['traceback'])
    finally:
        signal.alarm(0)
    report['exit'] = int(failed)
    report['logs'] = {str(path.relative_to(logs)): path.read_text(errors='backslashreplace')
                      for path in sorted(logs.rglob('*')) if path.is_file()}
    line = json.dumps(report, ensure_ascii=True, allow_nan=False, sort_keys=True)
    (logs / 'report.json').write_text(line + '\n')
    (logs / 'report.sha256').write_text(sha((line + '\n').encode()) + '  report.json\n')
    print(line, flush=True)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
