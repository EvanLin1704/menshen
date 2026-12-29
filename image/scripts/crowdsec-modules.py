#!/usr/bin/env python3
"""Report the union of modules actually linked into crowdsec and cscli.

Keep each dependency's required path/version: replacement paths identify the
build input, while OSV advisories use the original module's version ranges.
"""
import argparse
import json
import subprocess


def linked_modules(binaries):
    modules = {}
    for binary in binaries:
        metadata = subprocess.check_output(['go', 'version', '-m', binary], text=True)
        found = False
        for line in metadata.splitlines():
            fields = line.split()
            if not fields or fields[0] != 'dep':
                continue
            if len(fields) < 3 or not fields[2].startswith('v'):
                raise ValueError(f'Unversioned linked module in {binary}: {line}')
            _, name, version, *_ = fields
            if name in modules and modules[name] != version:
                raise ValueError(f'Conflicting linked versions for {name}')
            modules[name] = version
            found = True
        if not found:
            raise ValueError(f'No linked module metadata in {binary}')
    return [{'name': name, 'version': version} for name, version in sorted(modules.items())]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--component-version', required=True)
    parser.add_argument('binaries', nargs=2, metavar='BINARY')
    args = parser.parse_args()
    print(json.dumps({'componentVersion': args.component_version,
                      'modules': linked_modules(args.binaries)}, indent=2))
