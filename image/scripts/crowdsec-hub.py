#!/usr/bin/env python3
import base64
import hashlib
import json
from pathlib import Path

hub = Path('/data/crowdsec/hub')
index = json.loads((hub / '.index.json').read_bytes())
types = ('collections', 'parsers', 'scenarios', 'postoverflows', 'appsec-configs', 'appsec-rules', 'contexts')
seen = set()


def materialize(kind, name):
    if (kind, name) in seen:
        return
    seen.add((kind, name))
    item = index[kind][name]
    path = hub / item['path']
    if not path.resolve().is_relative_to(hub):
        raise ValueError(f'Unsafe hub path: {path}')
    data = base64.b64decode(item['content'], validate=True)
    if hashlib.sha256(data).hexdigest() != item['versions'][item['version']]['digest']:
        raise ValueError(f'Hub content hash mismatch: {kind}:{name}')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    for dependency_kind in types:
        for dependency in item.get(dependency_kind, []):
            materialize(dependency_kind, dependency)


for name in ('nginx', 'base-http-scenarios', 'http-cve', 'appsec-virtual-patching',
             'appsec-generic-rules', 'appsec-crs', 'suricata'):
    materialize('collections', 'crowdsecurity/' + name)
for name in ('syslog-logs', 'dateparse-enrich', 'whitelists'):
    materialize('parsers', 'crowdsecurity/' + name)
print(f'Hub: authenticated {len(seen)} YAML items from the pinned index')
