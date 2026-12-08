# Data and large artefacts

Nothing in this file is stored in git. Paths are relative to the repository root, as the code
expects them. **TODO:** fill in the storage location (`<STORAGE>`) and checksums.

Storage location: `<STORAGE: e.g. lab NAS path / cloud bucket / Zenodo DOI — to be filled in>`

## Raw inputs (public datasets)

| Local path | Content | Source | Version / date |
|---|---|---|---|
| `dataset/AIT/*_no-pcaps.zip` | AIT Log Data Set v2.1, 8 testbeds (template A) | `<URL>` (Zenodo, AIT-LDS) | v2.1 |
| `dataset/CAM-LDS/scenario_*.zip` | CAM-LDS / AttackBed, 34 runs (template B) | `<URL>` | `<version>` |
| `data/Ubuntu_18.04_CVE/com.ubuntu.bionic.cve.oval.xml.bz2` | Ubuntu OVAL (bionic) | https://security-metadata.canonical.com/oval/ | `<download date>` |
| `dataset/OVAL/ubuntu/com.ubuntu.{jammy,noble}.cve.oval.xml.bz2` | Ubuntu OVAL (jammy, noble) | same | `<download date>` |
| `dataset/OVAL/debian/osv/Debian_{9,11,12}_all.zip` | Debian OSV | https://osv-vulnerabilities.storage.googleapis.com/ | `<download date>` |
| `dataset/OVAL/debian/debian_security_tracker.json` | Debian security tracker (urgency only) | https://security-tracker.debian.org/tracker/data/json | `<download date>` |
| `dataset/NVD/nvdcve-2.0-*.json.gz` | NVD CVE 2.0 feeds | https://nvd.nist.gov/vuln/data-feeds | `<download date>` |
| `data/ait/`, `data/vulnerability_*` | Shared AIT preprocessing outputs (`python -m data_preprocessing prepare`, p = 0.1, seed 42) | generated | `<date>` |

## Generated artefacts (regenerable; archived for reuse)

| Local path | Content | Size (approx.) | Archive |
|---|---|---|---|
| `generate_network/common/` | Templates, vulnerability DB, patch-lag fit | ~1 MB | `<STORAGE>` |
| `generate_network/fitted/`, `generate_network/random/` | 2 × 3,400 networks with `F*` and MulVAL `M(F*)` | ~1.2 GB + ~1.1 GB | `<STORAGE>` |
| `generate_network/s2a/` | E1 per-network results | ~7 MB | `<STORAGE>` |
| `generate_network/s2b/` | Train tables, scorers (model weights), grids, scored test networks | ~210 MB | `<STORAGE>` |
| `generate_network/s3bench/` | Train tables, scorers (model weights), grids, scored test networks | ~150 MB | `<STORAGE>` |

Code version that produced the archived artefacts: commit `<sha>` of this repository.
