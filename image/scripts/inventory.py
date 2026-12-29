#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
import re
import shlex

root = Path(__file__).resolve().parents[1]
pins = {}
for line in (root / 'versions.env').read_text().splitlines():
    if line and not line.startswith('#'):
        key, value = line.split('=', 1)
        pins[key] = shlex.split(value)[0]
items = []
for key in pins['COMPONENTS'].split():
    artifact = 'CROWDSEC_SRC' if key == 'CROWDSEC' else key
    item = {'component': key.lower().replace('_', '-'),
            'version': pins[f'{key}_VERSION'], 'licence': pins[f'{key}_LICENCE'],
            'url': pins[f'{artifact}_URL'], 'sha256': pins[f'{artifact}_SHA256']}
    if key == 'CROWDSEC':
        item.update(build='source', go=pins['GO_VERSION'],
                    backends={'amd64': 'mattn, re2-wasm, musl static',
                              'arm64': 'modernc, re2-wasm, CGO_ENABLED=0'})
    if key == 'CROWDSEC_HUB':
        assert pins['CROWDSEC_HUB_VERSION'] == pins['CROWDSEC_HUB_SNAPSHOT']
        assert pins['CROWDSEC_HUB_SHA256'] == pins['CROWDSEC_HUB_INDEX_SHA256']
        item.update(build='snapshot', commit=pins['CROWDSEC_HUB_COMMIT'])
    if key == 'GO':
        item['scope'] = 'build-tool'

    if not re.fullmatch('[0-9a-f]{64}', item['sha256']):
        raise ValueError(f'Invalid SHA256 for {key}')
    items.append(item)
for key in pins.get('RUNTIME_APKS', '').split():
    artifact = 'APK_' + pins[f'{key}_APK']
    items.append({'component': key.lower().replace('_', '-'),
                  'version': pins[f'{key}_VERSION'],
                  'licence': pins[f'{key}_LICENCE'],
                  'url': pins[f'{artifact}_URL'],
                  'sha256': pins[f'{artifact}_SHA256']})
for architecture, prefix, list_key in (('amd64', 'APK', 'BUILD_APKS'),
                                        ('arm64', 'APK_ARM64', 'BUILD_APKS_ARM64')):
    for key in pins[list_key].split():
        if not re.fullmatch('[0-9a-f]{64}', pins[f'{prefix}_{key}_SHA256']):
            raise ValueError(f'Invalid {architecture} APK SHA256 for {key}')
    if architecture == 'arm64':
        for key in pins['RUNTIME_APKS'].split():
            artifact = f"{prefix}_{pins[f'{key}_APK']}"
            if f'{artifact}_URL' not in pins:
                continue
            items.append({'component': key.lower().replace('_', '-') + '-arm64',
                          'version': pins[f'{key}_VERSION'],
                          'licence': pins[f'{key}_LICENCE'],
                          'url': pins[f'{artifact}_URL'],
                          'sha256': pins[f'{artifact}_SHA256']})
for key in pins['CROWDSEC_HUB_DATA'].split():
    if not re.fullmatch('[0-9a-f]{64}', pins[f'HUB_DATA_{key}_SHA256']):
        raise ValueError(f'Invalid hub data SHA256 for {key}')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', pins[f'HUB_DATA_{key}_PATH']):
        raise ValueError(f'Unsafe hub data path for {key}')
parser = argparse.ArgumentParser()
parser.add_argument('--check', action='store_true')
args = parser.parse_args()
outputs = {root / 'inventory.json': json.dumps(items, indent=2) + '\n'}
dockerfile = root / 'Dockerfile'
if dockerfile.exists():
    content = dockerfile.read_text()
    for base in ('ALPINE_IMAGE', 'BUN_IMAGE', 'GO_IMAGE'):
        if not re.fullmatch(r'.+@sha256:[0-9a-f]{64}', pins[base]):
            raise ValueError(f'Invalid image digest for {base}')
        content = re.sub(r'^ARG ' + base + '=.*$', 'ARG ' + base + '=' + pins[base],
                         content, flags=re.M)
    outputs[dockerfile] = content
for path, content in outputs.items():
    if args.check:
        if not path.exists() or path.read_text() != content:
            raise SystemExit(f'{path}: regenerate with python3 image/scripts/inventory.py')
    else:
        path.write_text(content)
