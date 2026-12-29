# CRS parser fixtures

Copied unchanged from the installed `/usr/share/npc/crowdsec/seed/data/` in the
locally built `nginx-proxy-control:w3` image on 2026-11-20. The project pins
CrowdSec v1.8.2 and the seeded `crowdsecurity/crs` corpus identifies itself as
`OWASP_CRS/4.0.0-rc1`. The four files are complete, including copyright headers.
The seed flattens continuation lines; tests also reconstruct equivalent continued
statements to exercise the parser. `LICENSE` is the seed image's `CRS-LICENSE`
(Apache-2.0).
