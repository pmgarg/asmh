# Task digests and admitted test inventories for independent confirmation (review 04)

Registry digest `sha256:64e179ac8fb97f62d8a41f58060494e84d378c1e5870ffeadbd4e85de0cf42d3`; 159 admitted test nodes in 11 tasks. Full test ids: `task-inventory.json` (generated from `evals/registry/registry.json`).

| Task | Set | Admitted tests | Task digest |
|---|---|---|---|
| boltons-strutils-releases | TRAINING | 15 | `sha256:7b81db20e913ec0985957d3a2ac535e36f9c4d508e20ac8226ed30b85497ec97` |
| colorama-truecolor | PUBLIC_DEV | 13 | `sha256:06841db34a690861d95bb56ecfcbefee837f9d07499432e755ffb63365bd68f4` |
| expense-approval | PUBLIC_DEV | 17 | `sha256:0c8464ad6034002afa8c336c53559d37deea1bbd284f9c3f0b94bafee374185d` |
| invoice-incident | VALIDATION | 9 | `sha256:7ee1781746d73e4ceb75cabbf0bc48d32f23f318e6e860c5da972f7cb0a627da` |
| isodate-stdlib-tz | VALIDATION | 8 | `sha256:aa831b2626ced0f389f90407bdb4cad160605177a5faa1a6cbfa67a660396a18` |
| itsdangerous-key-rotation | VALIDATION | 7 | `sha256:2ffc2cf95f2b8dd71f163a5737bbcdac1dbec1fa90bd3c6e1c69416491c7e2a9` |
| md-table-injection | TRAINING | 10 | `sha256:253f20591e19efa1e48ac056f00249f2cdec0e1d9b8d8d362ebc0e76d1408231` |
| more-itertools-histogram | TRAINING | 11 | `sha256:c719590184a5ebbb12ad12556b41ae6a07cc303234b140bf8ac20573e48d7e80` |
| notes-saas | TRAINING | 20 | `sha256:58d58737d5e3568ef067aae1a140b2eb8ea3aa2ecaf8c3d5f003e737c1ef36fb` |
| rate-limiter | VALIDATION | 36 | `sha256:0cb2fe77eb1d3a89df922d26e298343d4f8f2712c3b7b4b6eaaaf4ed52ed730d` |
| tenacity-backoff-incident | PUBLIC_DEV | 13 | `sha256:04ed6c7b58652dee09c28266fa1ec850caa835727df6e50f2c13fa410d5b7172` |

Changed in review 04: itsdangerous-key-rotation (spec only), rate-limiter (spec, reference solution, +9 tests), tenacity-backoff-incident (spec, strengthened infinite-max test). All other task digests are unchanged from PR 7.
