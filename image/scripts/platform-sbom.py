#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('complete_sbom', root / 'scripts/complete-sbom.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
image_path, npm_path, output_path = map(Path, sys.argv[1:4])
arch = sys.argv[4]
if arch not in ('amd64', 'arm64'):
    raise SystemExit('Expected amd64 or arm64')
inventory = json.loads((root / 'image/inventory.json').read_text())
arm_equivalents = {x['component'].removesuffix('-arm64') for x in inventory
                   if x['component'].endswith('-arm64')}
selected = []
for item in inventory:
    name = item['component']
    if item.get('scope') == 'build-tool':
        continue
    if arch == 'amd64' and name.endswith('-arm64'):
        continue
    if arch == 'arm64':
        if name.endswith('-amd64') or name in arm_equivalents:
            continue
        item = {**item, 'component': name.removesuffix('-arm64')}
    selected.append(item)
result = module.complete(json.loads(image_path.read_text()), json.loads(npm_path.read_text()), selected)
result['metadata'].setdefault('properties', []).append({'name': 'npc:platform', 'value': 'linux/' + arch})
output_path.write_text(json.dumps(result, indent=2) + '\n')
print(f'CycloneDX linux/{arch}: {len(result["components"])} components')
