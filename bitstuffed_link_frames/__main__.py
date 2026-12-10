import argparse
import json
import sys

from .core import CodecError
from .files import run


def main():
    parser = argparse.ArgumentParser(description='Encode and verify BLF1 link captures')
    commands = parser.add_subparsers(dest='operation', required=True)
    for operation in ('encode', 'decode', 'verify'):
        command = commands.add_parser(operation)
        command.add_argument('input')
        if operation != 'verify':
            command.add_argument('--output', required=True)
        if operation != 'encode':
            command.add_argument('--recover', action='store_true')
    resolve = commands.add_parser('resolve')
    resolve.add_argument('input')
    resolve.add_argument('manifest')
    resolve.add_argument('--output', required=True)
    args = parser.parse_args()
    try:
        result = run(args.operation, args.input, getattr(args, 'output', None),
                     recover=getattr(args, 'recover', False),
                     manifest=getattr(args, 'manifest', None))
    except (CodecError, OSError) as error:
        if isinstance(error, CodecError):
            diagnostic = error.diagnostic()
        else:
            diagnostic = dict(category='io', offset=None, unit='byte', errno=error.errno)
        print(json.dumps(diagnostic), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
