#!/usr/bin/env python3
"""Install verified runtime notices and check the notices copied from an image."""

import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path


image = Path(__file__).resolve().parents[1]


def verify_runtime(root):
    manifest = json.loads((image / 'runtime-licenses.json').read_text())
    verified = set()
    for files in manifest.values():
        for name, entry in files.items():
            if (not re.fullmatch(r'[a-zA-Z0-9_.+-]+/[a-zA-Z0-9_.+-]+', name)
                    or any(part in ('.', '..') for part in name.split('/'))):
                raise SystemExit(f'Invalid runtime licence path: {name}')
            if hashlib.sha256((root / name).read_bytes()).hexdigest() != entry['sha256']:
                raise SystemExit(f'Stale runtime licence text: {name}')
            verified.add(name)
    return verified


def install_runtime(destination):
    source = image / 'licenses/runtime'
    for name in sorted(verify_runtime(source)):
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, target)


def check_image(licenses, inventory):
    runtime = verify_runtime(licenses / 'runtime')
    npm = licenses / 'npm'
    items = json.loads(inventory.read_text())
    expected = {f"{item['name']}@{item['version']}" for item in items}
    actual = set()
    for entry in npm.iterdir():
        packages = list(entry.iterdir()) if entry.name.startswith('@') else [entry]
        if not packages:
            raise SystemExit(f'Empty npm licence scope: {entry.name}')
        for package in packages:
            name = package.relative_to(npm).as_posix()
            if not package.is_dir() or not any(file.is_file() for file in package.iterdir()):
                raise SystemExit(f'Missing npm licence files: {name}')
            actual.add(name)
    if actual != expected:
        raise SystemExit(f'Unexpected npm licence directories: missing {sorted(expected - actual)}, '
                         f'extra {sorted(actual - expected)}')

    ui = licenses / 'ui/3rdpartylicenses.txt'
    if '@angular/core' not in ui.read_text(encoding='utf-8'):
        raise SystemExit('UI licence notices lack @angular/core')
    offer = licenses / 'SOURCE-OFFER.md'
    if not offer.is_file() or not offer.read_text(encoding='utf-8').strip():
        raise SystemExit('Missing or empty SOURCE-OFFER.md')
    print(f'LICENCE NOTICES PASS: {len(runtime)} runtime texts, {len(actual)} npm packages, Angular UI notices, source offer')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    install = commands.add_parser('install-runtime')
    install.add_argument('destination', type=Path)
    check = commands.add_parser('check-image')
    check.add_argument('licenses', type=Path)
    check.add_argument('inventory', type=Path)
    args = parser.parse_args()
    if args.command == 'install-runtime':
        install_runtime(args.destination)
    else:
        check_image(args.licenses, args.inventory)
