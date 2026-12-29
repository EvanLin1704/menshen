#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'release-assets.sh: %s\n' "$*" >&2; exit 1; }
[[ $# -eq 2 ]] || fail 'usage: scripts/release-assets.sh <tag> <dir>'
tag=$1
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$ ]] || (( ${#tag} > 128 )); then
    fail 'Expected a version tag such as v0.1.0 or v0.1.0-rc.1 (at most 128 characters).'
fi
[[ -d $2 && ! -L $2 ]] || fail "Expected a regular directory of image tars: $2"
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
out_dir=$(realpath -- "$2")
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT

python3 -I - "$out_dir" "$tag" "$staging/assets.json" <<'PY'
import json
from pathlib import Path
import re
import sys
import tarfile

directory, tag, listing = sys.argv[1:]
try:
    paths = sorted(Path(directory).iterdir())
    pattern = re.compile(rf'menshen-{re.escape(tag)}-linux-(amd64|arm64)\.tar')
    if not paths or any(path.is_symlink() or not path.is_file() or not pattern.fullmatch(path.name)
                        for path in paths):
        raise ValueError('Expected only regular image tars named menshen-<tag>-linux-<arch>.tar')
    if not any(path.name == f'menshen-{tag}-linux-amd64.tar' for path in paths):
        raise ValueError('The linux-amd64 image tar is required')
    for path in paths:
        arch = pattern.fullmatch(path.name).group(1)
        with tarfile.open(path, 'r:*') as archive:
            def read_json(name):
                members = [member for member in archive.getmembers() if member.name == name]
                if len(members) != 1 or not members[0].isfile():
                    raise ValueError(f'Expected exactly one regular {name} in the image tar')
                with archive.extractfile(members[0]) as stream:
                    return json.load(stream)

            manifest = read_json('manifest.json')
            if not isinstance(manifest, list) or len(manifest) != 1 or not isinstance(manifest[0], dict):
                raise ValueError('manifest.json must contain exactly one image entry')
            entry = manifest[0]
            expected = [f'ghcr.io/evanlin1704/menshen:{tag}']
            if entry.get('RepoTags') != expected:
                raise ValueError(f'RepoTags must equal {expected!r}; got {entry.get("RepoTags")!r}')
            config_name = entry.get('Config')
            if not isinstance(config_name, str) or not config_name:
                raise ValueError('The image entry must name a config blob')
            config = read_json(config_name)
            if not isinstance(config, dict) or config.get('os') != 'linux' or config.get('architecture') != arch:
                raise ValueError(f'The config blob must declare os=linux and architecture={arch}')
    Path(listing).write_text(json.dumps([path.name for path in paths]))
except (OSError, tarfile.TarError, ValueError) as error:
    sys.exit(f'release-assets.sh: invalid image assets: {error}')
PY

python3 -I - "$repo_root" "$staging" "$tag" <<'PY'
from pathlib import Path
import sys

root, target = map(Path, sys.argv[1:3])
tag = sys.argv[3]
for name in ('README.md', 'compose.yaml'):
    rendered = (root / 'release' / name).read_text().replace('@@VERSION@@', tag)
    if '@@' in rendered:
        sys.exit(f'release-assets.sh: unresolved template placeholder in {name}')
    (target / name).write_text(rendered)
PY

docker compose --project-directory "$repo_root" -f "$staging/compose.yaml" config --format json > "$staging/release.json"
docker compose --project-directory "$repo_root" -f "$repo_root/compose.yaml" config --format json > "$staging/root.json"
python3 -I - "$staging/release.json" "$staging/root.json" <<'PY'
import json
from pathlib import Path
import sys

services = []
for path in sys.argv[1:]:
    configured = json.loads(Path(path).read_text())['services']
    if set(configured) != {'init', 'npc', 'ips'} or len({service['image'] for service in configured.values()}) != 1:
        sys.exit('release-assets.sh: expected init, npc and ips using the same image')
    for service in configured.values():
        for key in ('build', 'image', 'pull_policy'):
            service.pop(key, None)
    services.append(configured)
if services[0] != services[1]:
    print('release-assets.sh: release Compose service drifted from compose.yaml', file=sys.stderr)
    for label, service in zip(('release', 'root'), services):
        print(f'{label}:\n{json.dumps(service, indent=2, sort_keys=True)}', file=sys.stderr)
    sys.exit(1)
PY

mv -- "$staging/compose.yaml" "$staging/README.md" "$out_dir/"
python3 -I - "$out_dir" "$staging/assets.json" <<'PY'
import json
from pathlib import Path
import sys

directory, listing = map(Path, sys.argv[1:])
expected = set(json.loads(listing.read_text())) | {'compose.yaml', 'README.md'}
paths = sorted(directory.iterdir())
actual = {path.name for path in paths}
if actual != expected or any(path.is_symlink() or not path.is_file() for path in paths):
    sys.exit(f'release-assets.sh: unexpected release assets: missing={sorted(expected - actual)}, '
             f'unexpected={sorted(actual - expected)}; all assets must be regular files')
for path in paths:
    path.chmod(0o644)
    print(f'{path.name}: {path.stat().st_size} bytes')
PY
