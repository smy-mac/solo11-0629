"""Offline tests and repeatable production workload with exact worker RSS."""
import argparse
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import select
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
from time import monotonic, sleep
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT / 'tests'))

import bitstuffed_link_frames as codec
from bitstuffed_link_frames.files import run
from bitstuffed_link_frames.streams import BLOCK
import reference as ref

PYTHON = sys.executable or os.readlink('/proc/self/exe')
SEED = 67193
KINDS = ('low', 'ff', 'random', 'abort')
FRAMES = 16
PAYLOAD = 4096
INJECT_AFTER = 8
BURST = '0' + '1' * 7 + '0010' * 1024
CAPTURE_CAP = 100 * 1024
INJECT_OFFSETS = (266998, 266995)
INPUT_DIGESTS = (
    '636986114a91868cc57cb9766af41f614ca60bfbf19340b4d1aeb58ecaece825',
    '0eb24256944b4acb3119077b71af39980ff89285a2b27927be2fb807388623ca',
    'ff1038335f745f01ad6e193ebb90c18b948762cd0db70f05e73203298b2665f2',
    '7ed43fbe449bf6a0ad7d8ff81618851ba87fdb56e997b90251931bfdfef6ac1e',
    '8ee1649cae19ff7985de4ab79948742c97bd88940fbb86519c7c610a705f1255',
    '385737dbaf4df229912d578c525809a857fa940a827991dacbfd0aa0de063432',
    '5f09ae6a84a87f0bce18d6cfb292d91a5ef2788dd1a6a6670a463cf2edcaa6a8',
    '3310998289351360f3a47677b752814c9df998e506668c1bed1897f08d707baf',
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def input_bytes(worker, kind):
    rng = random.Random(SEED + worker * 4 + kind)
    bodies = []
    for frame in range(FRAMES):
        if kind == 0:
            payload = bytes([frame]) * PAYLOAD
        elif kind == 1:
            payload = b'\xff' * PAYLOAD
        else:
            payload = rng.randbytes(PAYLOAD)
        bodies.append(ref.body(payload, seq=frame, address=worker + 1))
    return ref.records(bodies)


def inject(path, destination):
    with path.open('rb') as stream:
        raw = stream.read(CAPTURE_CAP + 1)
    require(len(raw) <= CAPTURE_CAP, 'injector capture bound exceeded')
    line = ref.line_of(raw)
    at = 0
    for _ in range(INJECT_AFTER + 1):
        at = line.index(ref.FLAG, at) + len(ref.FLAG)
    destination.write_bytes(ref.capture(line[:at] + BURST + ref.FLAG + line[at:]))
    return at


def worker_job(directory, worker, ready, gate, logs):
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
        result = []
        for kind in KINDS:
            folder = directory / kind
            encoded = run('encode', folder / 'input.blr', folder / 'clean.blf')
            capture_path = folder / 'clean.blf'
            position = None
            if kind == 'abort':
                damaged = folder / 'damaged.blf'
                position = inject(capture_path, damaged)
                capture_path = damaged
            decoded = run('decode', capture_path, folder / 'output.blr', recover=kind == 'abort')
            result.append(dict(kind=kind, encoded=encoded, decoded=decoded, injected_at_bit=position))
        completed = monotonic()
        print(json.dumps(dict(pid=os.getpid(), completed=completed, captures=result)), flush=True)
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


def run_round(directory, logs, whole_deadline, entry):
    logs.mkdir()
    for worker in range(2):
        for kind, name in enumerate(KINDS):
            folder = directory / str(worker) / name
            folder.mkdir(parents=True)
            (folder / 'input.blr').write_bytes(input_bytes(worker, kind))
    ready_r, ready_w = os.pipe()
    gate_r, gate_w = os.pipe()
    active = {}
    statuses = {}
    entry['statuses'] = statuses
    deadline = min(whole_deadline, monotonic() + 120)
    try:
        for worker in range(2):
            pid = os.fork()
            if pid == 0:
                os.close(ready_r)
                os.close(gate_w)
                worker_job(directory / str(worker), worker, ready_w, gate_r, logs)
                os._exit(1)
            active[pid] = worker
        os.close(ready_w)
        ready_w = None
        os.close(gate_r)
        gate_r = None
        ready = b''
        while len(ready) < 2:
            require(select.select([ready_r], [], [], max(0, deadline - monotonic()))[0], 'worker barrier timed out')
            batch = os.read(ready_r, 2 - len(ready))
            require(batch, 'worker closed barrier before starting')
            ready += batch
        require(ready == b'RR', 'unexpected barrier data')
        start = monotonic()
        os.close(gate_w)
        gate_w = None
        while active:
            require(monotonic() < deadline, 'worker round timed out')
            for pid in tuple(active):
                got, status, usage = os.wait4(pid, os.WNOHANG)
                if got:
                    worker = active.pop(pid)
                    statuses[worker] = dict(pid=pid, exit=os.waitstatus_to_exitcode(status), ru_maxrss=usage.ru_maxrss)
                    require(statuses[worker]['exit'] == 0, f'worker {pid} failed')
            if active:
                sleep(0.01)
    finally:
        for pid in active:
            kill(pid)
        for pid, worker in active.items():
            _, status, usage = os.wait4(pid, 0)
            statuses[worker] = dict(pid=pid, exit=os.waitstatus_to_exitcode(status), ru_maxrss=usage.ru_maxrss)
        for fd in (ready_r, ready_w, gate_r, gate_w):
            if fd is not None:
                os.close(fd)
    entry['workers'] = workers = [json.loads((logs / f'{i}.stdout').read_text()) for i in range(2)]
    for index, worker in enumerate(workers):
        require(worker['pid'] == statuses[index]['pid'], 'worker PID mismatch')
    elapsed = max(worker['completed'] for worker in workers) - start
    require(math.isfinite(elapsed) and elapsed > 0, 'invalid elapsed time')
    entry.update(seconds=elapsed, mib_per_second=(2 * 4 * FRAMES * PAYLOAD / 1024**2) / elapsed)
    for index, worker in enumerate(workers):
        for data in worker['captures']:
            kind = data['kind']
            folder = directory / str(index) / kind
            original = (folder / 'input.blr').read_bytes()
            restored = (folder / 'output.blr').read_bytes()
            bodies = ref.read_records(original)
            clean = (folder / 'clean.blf').read_bytes()
            data['clean_capture_bytes'] = len(clean)
            line = ref.line_of(clean)
            require(ref.interpret(clean) == bodies and restored == original, 'independent record mismatch')
            require(len(bodies) == FRAMES and data['decoded']['output']['sha256'] == sha(original), 'record summary mismatch')
            require(data['encoded']['valid_bits'] == len(line), 'valid bit mismatch')
            require(data['encoded']['stuffed_bits'] == len(line) - (FRAMES + 1) * 8 -
                    sum(8 * (len(body) + 2) for body in bodies), 'stuffing count mismatch')
            if kind == 'abort':
                damaging = (folder / 'damaged.blf').read_bytes()
                data['decode_capture_bytes'] = len(damaging)
                damaged = ref.line_of(damaging)
                expected_at = sum(len(part) + len(ref.FLAG) for part in line.split(ref.FLAG)[:INJECT_AFTER + 1])
                require(data['injected_at_bit'] == expected_at == INJECT_OFFSETS[index], 'injection offset mismatch')
                require(damaged == line[:expected_at] + BURST + ref.FLAG + line[expected_at:], 'injection bytes mismatch')
                require(ref.interpret(damaging, skip=INJECT_AFTER) == bodies, 'independent recovery mismatch')
                require(data['decoded']['errors'] == {'abort': 1} and data['decoded']['lossy'] and
                        data['decoded']['first_error'] == dict(category='abort', offset=expected_at + 7, unit='bit'),
                        'recovery diagnostics mismatch')
            else:
                data['decode_capture_bytes'] = len(clean)
                require(not data['decoded']['lossy'] and not data['decoded']['errors'], 'unexpected damage')
            require(data['decoded']['recovered_frames'] == FRAMES, 'frame count mismatch')
    entry['verified'] = True


def read_system(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return 'unknown'


def environment():
    interfaces = 'unknown'
    if Path('/sys/class/net').is_dir():
        interfaces = sorted(p.name for p in Path('/sys/class/net').iterdir())
    blocked_families = []
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            with socket.socket(family, socket.SOCK_STREAM):
                pass
        except OSError as error:
            if error.errno in (errno.EPERM, errno.EACCES):
                blocked_families.append(family.name)
    isolation = 'unknown'
    if len(blocked_families) == 2:
        isolation = 'IPv4 and IPv6 socket creation denied'
    elif interfaces == ['lo']:
        isolation = 'loopback-only'
    return dict(machine=platform.node(), architecture=platform.machine(), platform=platform.platform(),
                kernel=platform.system(), host_platform=os.environ.get('BASELINE_HOST_PLATFORM', 'unknown'),
                python=platform.python_version(), interpreter=PYTHON, image=os.environ.get('BASELINE_IMAGE', 'unknown'),
                image_digest=os.environ.get('BASELINE_IMAGE_DIGEST', 'unknown'),
                runtime_limits={name: read_system('/sys/fs/cgroup/' + name) for name in
                                ('cpu.max', 'memory.max', 'pids.max', 'cpuset.cpus.effective')},
                network_interfaces=interfaces, ipv4_routes=read_system('/proc/net/route'),
                network_isolation=isolation, denied_socket_families=blocked_families,
                launcher=os.environ.get('BASELINE_LAUNCHER', 'unknown'),
                role='local execution', module=str(Path(codec.__file__).resolve()))


def tests(logs, deadline, evidence):
    command = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
    evidence['command'] = command
    with (logs / 'tests.stdout').open('wb') as out, (logs / 'tests.stderr').open('wb') as err:
        child = subprocess.Popen(command, cwd=ROOT, stdout=out, stderr=err, start_new_session=True)
        try:
            evidence['exit'] = child.wait(timeout=min(120, max(0, deadline - monotonic())))
        finally:
            if child.returncode is None:
                os.killpg(child.pid, signal.SIGKILL)
                evidence['exit'] = child.wait()
    require(evidence['exit'] == 0, 'unittest failed')


def timed_out(_signal, _frame):
    raise TimeoutError('baseline hard deadline reached')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    logs = args.report_dir.resolve() if args.report_dir else Path(tempfile.mkdtemp(prefix='blf-report-'))
    if args.report_dir:
        require(not logs.is_relative_to(ROOT), 'report directory must be outside source')
        logs.mkdir(parents=True, exist_ok=True)
        require(not any(logs.iterdir()), 'report directory must be empty')
    deadline = monotonic() + 600
    report = dict(kind='systems-baseline-v1', environment=environment(), checks=[], measurements=[],
                  command=[PYTHON, '-B', 'tools/verify_baseline.py', *sys.argv[1:]],
                  rounds=[], tests={}, rss_scope='maximum per-PID lifetime wait4 ru_maxrss among six measured workers',
                  workload=dict(records=128, concurrency=2, warmup=1, repetitions=3, seed=SEED,
                                captures_per_worker=4, frames_per_capture=FRAMES, payload_bytes_per_frame=PAYLOAD,
                                payload_bytes_per_round=524288, capture_block_bytes=BLOCK,
                                capture_read_requests='4, 8, min(8192, remaining packed bytes) until exhausted, 1 for EOF',
                                record_read_requests='4, then (1, 3, body length) per record, 1 for EOF',
                                injection=dict(after_frame=INJECT_AFTER, abort_and_noise_bits=len(BURST),
                                               expected_errors={'abort': 1}, offsets=list(INJECT_OFFSETS)), inputs=[]))
    failed = True
    signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(600)
    try:
        require(Path(codec.__file__).resolve().is_relative_to(ROOT), 'wrong production module imported')
        require(hasattr(os, 'wait4') and platform.system() in ('Linux', 'Darwin'), 'unknown RSS accounting platform')
        require(__debug__, 'reference asserts must be enabled')
        modules = sorted((ROOT / 'bitstuffed_link_frames').glob('*.py'))
        for module in modules:
            compile(module.read_bytes(), str(module), 'exec')
        report['checks'].append(dict(name='production modules compile and import from source', passed=True))
        for worker in range(2):
            for kind, name in enumerate(KINDS):
                source = input_bytes(worker, kind)
                digest = sha(source)
                require(digest == INPUT_DIGESTS[4 * worker + kind], 'frozen fixture digest mismatch')
                report['workload']['inputs'].append(dict(worker=worker, kind=name, bytes=len(source), sha256=digest))
        tests(logs, deadline, report['tests'])
        for name in ('normal and malformed codec vectors', 'SIGKILL preserves previous output and restart recovers',
                     'strict and recovery publication paths'):
            report['checks'].append(dict(name=name, passed=True))
        with tempfile.TemporaryDirectory(prefix='blf-workload-') as root:
            for index in range(4):
                entry = dict(index=index, warmup=index == 0)
                report['rounds'].append(entry)
                run_round(Path(root) / str(index), logs / f'round-{index}', deadline, entry)
        report['checks'].append(dict(name='concurrent mixed captures independently verified', passed=True))
        measured = report['rounds'][1:]
        divisor = 1024 if platform.system() == 'Darwin' else 1
        rss = [status['ru_maxrss'] / divisor for entry in measured for status in entry['statuses'].values()]
        require(len(rss) == 6 and all(math.isfinite(x) and x > 0 for x in rss), 'incomplete RSS measurements')
        report['measurements'] = [dict(name='throughput', value=statistics.median(
            entry['mib_per_second'] for entry in measured), unit='MiB/s'),
            dict(name='peak_rss', value=max(rss), unit='KiB')]
        failed = False
    except Exception as error:
        report['checks'].append(dict(name='baseline completed', passed=False))
        report['failure'] = repr(error)
        report['traceback'] = traceback.format_exc()
        sys.stderr.write(report['traceback'])
    finally:
        signal.alarm(0)
    report['exit'] = int(failed)
    report['logs'] = {str(path.relative_to(logs)): path.read_text(errors='backslashreplace')
                      for path in sorted(logs.rglob('*')) if path.is_file()}
    # A separate copy allows exact retention even when the caller truncates its console.
    line = json.dumps(report, ensure_ascii=True, allow_nan=False, sort_keys=True)
    (logs / 'report.json').write_text(line + '\n')
    (logs / 'report.sha256').write_text(sha((line + '\n').encode()) + '  report.json\n')
    print(line, flush=True)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
