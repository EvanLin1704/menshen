# Third-party components

Menshen's own code is licensed under the GNU Affero General Public License, version 3 only
(`AGPL-3.0-only`, see [`LICENSE`](LICENSE)). Upstream components retain their respective licences.

The npm licence summary is generated from the frozen installation by
[`scripts/check-deps.ts`](scripts/check-deps.ts). It prints the control-plane
dependency budget, the UI dependency allow-list, and a sorted package/version/
licence summary (including build and test tools and recorded exceptions).
Generate a local copy with:

```sh
bun install --frozen-lockfile
bun run check-deps > /tmp/npc-npm-licences.txt
```

The same summary appears in the CI `checks` job log. Exact, dated approvals are
recorded in [`scripts/licence-exceptions.json`](scripts/licence-exceptions.json).
The production Angular build also emits `3rdpartylicenses.txt` under `ui/dist/`.

Image binaries, source-built libraries, runtime platform components, source links
and the copyleft parts inside upstream binaries are documented in
[`image/THIRD_PARTY.md`](image/THIRD_PARTY.md). The image carries the licence texts
under `/usr/share/licenses/`, including the npm packages compiled into `npc` (`npm/`)
and the admin UI's bundled packages (`ui/3rdpartylicenses.txt`). The GPL and LGPL components
come with a written source offer in `/usr/share/licenses/SOURCE-OFFER.md`. `bun run check-third-party` checks
its component/version/licence coverage against `image/versions.env`; it does
not approve upstream transitive licences. The CI SBOM artifact combines Syft's
image and npm lockfile catalogs with that pinned image inventory.
