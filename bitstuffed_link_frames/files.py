"""Local filesystem publication and CLI input adapters."""
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import select
import stat
from struct import pack
import sys
from time import monotonic

from .core import CodecError, Limits, check_deadline
from .resolve import resolve_capture
from .streams import BLOCK, decode_capture, encode_records, write_exact

PREFIX = '.blf-private-'


class FDSource:
    def __init__(self, fd, deadline):
        self.fd = fd
        self.deadline = deadline
        self.regular = stat.S_ISREG(os.fstat(fd).st_mode)

    def read(self, size):
        if self.regular:
            return os.read(self.fd, size)
        while True:
            if not select.select([self.fd], [], [], max(0, self.deadline - monotonic()))[0]:
                raise CodecError('deadline', None, 'byte')
            try:
                return os.read(self.fd, size)
            except BlockingIOError:
                check_deadline(self.deadline, None, 'byte')


@contextmanager
def input_source(path, deadline):
    if path != '-':
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            source = FDSource(fd, deadline)
            if not source.regular:
                raise CodecError('input_type', None, 'byte')
            yield source
        finally:
            os.close(fd)
    else:
        fd = sys.stdin.fileno()
        source = FDSource(fd, deadline)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        if not source.regular:
            fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        try:
            yield source
        finally:
            if not source.regular:
                fcntl.fcntl(fd, fcntl.F_SETFL, flags)


def _inspect_target(parent, name, sources):
    try:
        target = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(target.st_mode):
        raise CodecError('output_type', None, 'byte')
    for source in sources:
        identity = os.fstat(source.fd)
        if (identity.st_dev, identity.st_ino) == (target.st_dev, target.st_ino):
            raise CodecError('same_file', None, 'byte')


def _owned_regular(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
            info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)


def _barrier(deadline):
    value = os.environ.get('BLF_TEST_BARRIER_FDS')
    if value is None:
        return
    ready, resume = map(int, value.split(','))
    os.write(ready, b'R')
    if not select.select([resume], [], [], max(0, deadline - monotonic()))[0]:
        raise CodecError('deadline', None, 'byte')
    if os.read(resume, 1) != b'G':
        raise CodecError('test_barrier', None, 'byte')


def publish(sources, destination, produce, deadline):
    path = Path(destination)
    if os.fspath(destination) == '-' or not path.name or path.name.startswith(PREFIX):
        raise CodecError('output_path', None, 'byte')
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    key = PREFIX + sha256(os.fsencode(path.name)).hexdigest()
    try:
        try:
            os.mkdir(key, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        workspace = os.open(key, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            info = os.fstat(workspace)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise CodecError('output_workspace', None, 'byte')
            # The persistent private directory itself supplies the stable lock inode.
            try:
                fcntl.flock(workspace, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise CodecError('output_busy', None, 'byte') from error
            _inspect_target(parent, path.name, sources)
            try:
                leftover = os.stat('pending', dir_fd=workspace, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not _owned_regular(leftover):
                    raise CodecError('output_workspace', None, 'byte')
                os.unlink('pending', dir_fd=workspace)
            fd = os.open('pending', os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=workspace)
            replaced = False
            try:
                with os.fdopen(fd, 'w+b') as temp:
                    os.fchmod(temp.fileno(), 0o600)
                    result = produce(temp)
                    temp.flush()
                    check_deadline(deadline, None, 'byte')
                    os.fsync(temp.fileno())
                _barrier(deadline)
                _inspect_target(parent, path.name, sources)
                check_deadline(deadline, None, 'byte')
                os.replace('pending', path.name, src_dir_fd=workspace, dst_dir_fd=parent)
                replaced = True
                try:
                    os.fsync(parent)
                    os.fsync(workspace)
                except OSError as error:
                    raise CodecError('commit_uncertain', None, 'byte') from error
                return result
            finally:
                if not replaced:
                    os.unlink('pending', dir_fd=workspace)
        finally:
            os.close(workspace)
    finally:
        os.close(parent)


def _verify_output(temp, expected, deadline):
    digest = sha256()
    size = 0
    while True:
        check_deadline(deadline, size, 'byte')
        block = temp.read(min(BLOCK, expected['bytes'] - size + 1))
        if not block:
            break
        size += len(block)
        if size > expected['bytes']:
            break
        digest.update(block)
    if size != expected['bytes'] or digest.hexdigest() != expected['sha256']:
        raise CodecError('output_check', size, 'byte')


def run(operation, input_path, output_path=None, *, recover=False, limits=Limits(), manifest=None):
    deadline = monotonic() + limits.seconds
    if operation == 'resolve':
        if manifest is None or input_path == '-' or manifest == '-':
            raise CodecError('input_type', None, 'byte')
        with input_source(input_path, deadline) as capture, \
                input_source(manifest, deadline) as listing:
            def produce(temp):
                result = resolve_capture(capture, listing, temp.write, limits=limits, deadline=deadline)
                temp.seek(0)
                _verify_output(temp, result['output'], deadline)
                return result

            return publish((capture, listing), output_path, produce, deadline)
    with input_source(input_path, deadline) as source:
        if operation == 'verify':
            return decode_capture(source, recover=recover, limits=limits, deadline=deadline)

        def produce(temp):
            if operation == 'encode':
                if limits.capture_bytes < 12:
                    raise CodecError('capture_budget', 0, 'byte')
                write_exact(temp.write, b'BLF1' + bytes(8), deadline, 0)
                result = encode_records(source, temp.write, limits=limits, deadline=deadline)
                temp.seek(4)
                write_exact(temp.write, pack('<Q', result['valid_bits']), deadline, 4)
                temp.seek(0)
                verified = decode_capture(temp, limits=limits, deadline=deadline)
                if verified['output'] != result['output'] or verified['valid_bits'] != result['valid_bits']:
                    raise CodecError('output_check', None, 'byte')
                return result
            if operation != 'decode':
                raise ValueError('unknown operation')
            result = decode_capture(source, temp.write, recover=recover, limits=limits, deadline=deadline)
            temp.seek(0)
            _verify_output(temp, result['output'], deadline)
            return result

        return publish((source,), output_path, produce, deadline)
