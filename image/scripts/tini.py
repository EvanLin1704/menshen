#!/usr/bin/env python3
"""Install Alpine's tini-static APK member and check the resulting ELF."""

import argparse
from pathlib import Path
import struct
import tarfile


def check_static_elf(data):
    if data[:4] != b'\x7fELF' or len(data) < 16 or data[4:5] not in (b'\x01', b'\x02') or data[5] not in (1, 2):
        raise SystemExit('tini: expected an ELF file')
    wide = data[4] == 2
    endian = '<' if data[5] == 1 else '>'
    header = struct.Struct(endian + ('HHIQQQIHHHHHH' if wide else 'HHIIIIIHHHHHH'))
    if len(data) < 16 + header.size:
        raise SystemExit('tini: truncated ELF header')
    kind, _, _, entry, offset, _, _, _, size, count, *_ = header.unpack_from(data, 16)
    if (kind not in (2, 3) or not entry or offset < 16 + header.size or size != (56 if wide else 32)
            or not count or offset + size * count > len(data)):
        raise SystemExit('tini: invalid executable program headers')
    types = {struct.unpack_from(endian + 'I', data, offset + size * i)[0] for i in range(count)}
    if 3 in types or 1 not in types:
        raise SystemExit('tini: expected a static ELF with no PT_INTERP')


def install(apk, destination):
    with tarfile.open(apk, ignore_zeros=True) as archive:
        members = [member for member in archive if member.name == 'sbin/tini-static']
        if len(members) != 1 or not members[0].isfile():
            raise SystemExit('tini: expected one regular sbin/tini-static in the APK')
        with archive.extractfile(members[0]) as member:
            data = member.read()
    check_static_elf(data)
    destination.write_bytes(data)
    destination.chmod(0o755)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    install_command = commands.add_parser('install')
    install_command.add_argument('apk', type=Path)
    install_command.add_argument('destination', type=Path)
    check_command = commands.add_parser('check')
    check_command.add_argument('binary', type=Path)
    args = parser.parse_args()
    if args.command == 'install':
        install(args.apk, args.destination)
    else:
        check_static_elf(args.binary.read_bytes())
        print('TINI ELF PASS: static executable with no PT_INTERP')
