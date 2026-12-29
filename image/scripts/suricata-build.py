#!/usr/bin/env python3
import hashlib
import io
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import urllib.request

pins = dict((key, shlex.split(value)[0]) for key, value in
            (line.split('=', 1) for line in Path('/build/image/versions.env').read_text().splitlines()
             if line and not line.startswith('#')))
stage = Path('/suricata-root')
out = Path('/ips-out')
stage.mkdir()
(out / 'etc/npc/suricata').mkdir(parents=True)
(out / 'usr/bin').mkdir(parents=True)
records = []
metadata_keys = {'pkgname': 'P', 'pkgver': 'V', 'arch': 'A', 'size': 'I', 'pkgdesc': 'T',
                 'url': 'U', 'license': 'L', 'origin': 'o', 'maintainer': 'm', 'commit': 'c'}
for key in pins['SURICATA_RUNTIME_APKS'].split():
    artifact = 'APK_' + pins[key + '_APK']
    data = urllib.request.urlopen(pins[artifact + '_URL'], timeout=120).read()
    assert hashlib.sha256(data).hexdigest() == pins[artifact + '_SHA256'], artifact
    with tarfile.open(fileobj=io.BytesIO(data), ignore_zeros=True) as archive:
        metadata = archive.extractfile('.PKGINFO').read().decode()
        values = dict(line.split(' = ', 1) for line in metadata.splitlines() if ' = ' in line)
        assert values['pkgver'] == pins[key + '_VERSION'], key
        if key not in ('MUSL', 'LIBGCC', 'LIBSTDCXX'):
            assert values['license'] == pins[key + '_LICENCE'], key
            records.append('\n'.join(f'{target}:{values[source]}' for source, target in metadata_keys.items()
                                     if source in values))
        for member in archive.getmembers():
            name = member.name
            if not (name in ('usr/bin/suricata', 'usr/share/misc/magic.mgc') or
                    re.fullmatch(r'(?:usr/)?lib/[^/]+\.so(?:\.[^/]+)*', name) or
                    name in ('etc/suricata/classification.config', 'etc/suricata/reference.config',
                             'etc/suricata/threshold.config')):
                continue
            archive.extract(member, stage, filter='data')

env = {'PATH': '/usr/bin:/bin', 'LD_LIBRARY_PATH': f'{stage}/lib:{stage}/usr/lib'}
binary = stage / 'usr/bin/suricata'
linkage = subprocess.check_output(['ldd', str(binary)], env=env, stderr=subprocess.STDOUT).decode()
assert 'not found' not in linkage and 'Error' not in linkage, linkage
for source in re.findall(r'=> (\S+)', linkage):
    source = Path(source)
    if re.fullmatch(r'/lib/ld-musl-[^/]+\.so\.1', str(source)):
        source = stage / source.relative_to('/')
    assert source.is_relative_to(stage), source
    destination = out / source.relative_to(stage)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
shutil.copy2(binary, out / 'usr/bin/suricata')
(out / 'usr/share/misc').mkdir(parents=True)
shutil.copyfile(stage / 'usr/share/misc/magic.mgc', out / 'usr/share/misc/magic.mgc')
info = subprocess.check_output([str(binary), '--build-info'], env=env).decode()
assert 'AF_PACKET' in info
(out / 'etc/npc/suricata-build-info.txt').write_text(info)
(out / 'etc/npc/suricata-linkage.txt').write_text(linkage.replace(str(stage), ''))
for name in ('classification.config', 'reference.config', 'threshold.config'):
    shutil.copyfile(stage / 'etc/suricata' / name, out / 'etc/npc/suricata' / name)
shutil.copyfile('/build/image/rootfs/etc/npc/suricata/suricata.yaml', out / 'etc/npc/suricata/suricata.yaml')
Path('/ips-installed').write_text('\n\n'.join(records) + '\n\n')
notices = json.loads(Path('/build/image/suricata-licenses.json').read_text())
for component, files in notices.items():
    for filename, digest in files.items():
        source = Path('/build/image/licenses/suricata') / filename
        assert hashlib.sha256(source.read_bytes()).hexdigest() == digest, filename
        destination = out / 'usr/share/licenses/suricata' / filename
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
