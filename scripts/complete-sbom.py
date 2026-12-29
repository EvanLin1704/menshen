#!/usr/bin/env python3
import json
from pathlib import Path
import sys


def complete(image, npm, inventory):
    if any(bom.get('bomFormat') != 'CycloneDX' for bom in (image, npm)):
        raise ValueError('Both Syft inputs must be CycloneDX JSON')
    if image['specVersion'] != npm['specVersion']:
        raise ValueError('Syft inputs must use the same CycloneDX specification')
    if not npm.get('components'):
        raise ValueError('The npm lockfile catalog is empty')

    components = {}
    for component in [*image.get('components', []),
                      npm['metadata']['component'], *npm['components']]:
        ref = component['bom-ref']
        if ref in components and components[ref] != component:
            raise ValueError(f'Conflicting component reference: {ref}')
        components[ref] = component
    dependencies = {}
    for bom in (image, npm):
        for dependency in bom.get('dependencies', []):
            dependencies.setdefault(dependency['ref'], set()).update(dependency.get('dependsOn', []))

    root_ref = image['metadata']['component']['bom-ref']
    dependencies.setdefault(root_ref, set()).add(npm['metadata']['component']['bom-ref'])
    for item in inventory:
        ref = 'npc:inventory:' + item['component']
        if ref in components:
            raise ValueError(f'Duplicate inventory component: {ref}')
        excluded = item['component'].endswith('-arm64')
        components[ref] = {
            'type': 'library', 'bom-ref': ref,
            'name': item['component'], 'version': item['version'],
            'scope': 'excluded' if excluded else 'required',
            'licenses': [{'license': {'name': item['licence']}}],
            'externalReferences': [{'type': 'distribution', 'url': item['url'],
                                    'hashes': [{'alg': 'SHA-256', 'content': item['sha256']}]}],
            'properties': [{'name': 'npc:inventory-source', 'value': 'image/versions.env'}],
        }
        if not excluded:
            dependencies[root_ref].add(ref)
    image['components'] = list(components.values())
    image['dependencies'] = [{'ref': ref, 'dependsOn': sorted(children)}
                             for ref, children in sorted(dependencies.items())]
    known_refs = {root_ref, *components}
    for dependency in image['dependencies']:
        if dependency['ref'] not in known_refs or not set(dependency['dependsOn']) <= known_refs:
            raise ValueError('Dangling CycloneDX dependency reference')
    return image


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('Usage: complete-sbom.py IMAGE.cdx.json NPM.cdx.json OUTPUT.cdx.json')
    image_path, npm_path, output_path = map(Path, sys.argv[1:])
    inventory_path = Path(__file__).resolve().parents[1] / 'image' / 'inventory.json'
    result = complete(json.loads(image_path.read_text()), json.loads(npm_path.read_text()),
                      json.loads(inventory_path.read_text()))
    output_path.write_text(json.dumps(result, indent=2) + '\n')
    print(f'CycloneDX: {len(result["components"])} components from image, lockfile and inventory.')
