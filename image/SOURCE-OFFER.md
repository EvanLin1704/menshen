# Source code offer (GPL and LGPL components)

The Menshen release image (`menshen`) contains the programs and libraries listed below, which are
licensed under the GNU General Public License (GPL) or the GNU Lesser General Public License (LGPL). They are
redistributed unmodified.

For at least three years after a release of this image was last made available for download, the maintainer will
give anyone who asks a complete machine-readable copy of the corresponding source code of these components for that
release, for no more than the cost of physically providing it. The copy contains the upstream source archives, the
build recipes and patches the binaries were built with, and, for the libraries statically linked into
`/usr/local/bin/npc`, the source of Bun at the same version, which is needed to relink it with a modified library.

To ask for it, open an issue at https://github.com/EvanLin1704/menshen/issues and name the release (for example `v0.2.8`).

The licence texts are in this directory; `THIRD_PARTY.md` lists every component and its licence.

<!-- BEGIN GENERATED: bun scripts/source-archive.ts render-offer -->

| Component | Version | Licence | Source kept |
| --- | --- | --- | --- |
| libgcc | 15.2.0-r5 | GPL-3.0-or-later WITH GCC-exception-3.1 | upstream archive, Alpine recipe and 44 patches |
| libstdcxx | 15.2.0-r5 | GPL-3.0-or-later WITH GCC-exception-3.1 | upstream archive, Alpine recipe and 44 patches |
| suri-libbpf | 1.7.0-r1 | LGPL-2.1-only OR BSD-2-Clause | upstream archive, Alpine recipe and 2 patches |
| suri-libcap-ng | 0.8.5-r2 | GPL-2.0-or-later AND LGPL-2.1-or-later | upstream archive, Alpine recipe and 1 patch |
| suri-libelf | 0.195-r0 | GPL-3.0-or-later AND ( GPL-2.0-or-later OR LGPL-3.0-or-later ) | upstream archive, Alpine recipe and 4 patches |
| suri-libmnl | 1.0.5-r2 | LGPL-2.1-or-later | upstream archive, Alpine recipe and 1 patch |
| suri-libnetfilter-log | 1.0.2-r2 | GPL-2.0-only | upstream archive and Alpine recipe |
| suri-libnetfilter-queue | 1.0.5-r2 | GPL-2.0-or-later | upstream archive and Alpine recipe |
| suri-libnfnetlink | 1.0.2-r3 | GPL-2.0-only | upstream archive and Alpine recipe |
| suri-lz4-libs | 1.10.0-r1 | BSD-2-Clause AND GPL-2.0-or-later | upstream archive and Alpine recipe |
| suricata | 8.0.8-r0 | GPL-2.0-only | upstream archive, Alpine recipe and 3 recipe files |
| suri-zstd-libs | 1.6.0-r1 | BSD-3-Clause OR GPL-2.0-or-later | upstream archive, Alpine recipe and 1 patch |
| npc (Bun 1.4.5 runtime: JavaScriptCore, WTF, bmalloc, tinycc) | 1.4.5 | LGPL-2.0-or-later (JavaScriptCore), LGPL-2.1-or-later (tinycc), MIT (Bun) | WebKit d6375c72 (JavaScriptCore, WTF, bmalloc, build system), tinycc 05f0fafa, Bun bun-v1.4.5 |

<!-- END GENERATED -->
