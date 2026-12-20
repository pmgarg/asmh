# Approved change-request overlays

The frozen baseline under `design/baseline/` is never edited. A design change is a controlled change request in
`governance/change-requests/`; only after the owner approves it does its overlay land here as a separate file
(`CR-NNNN.<topic>.md` or a machine-readable patch), referenced by the code that depends on it.
Approved: CR-0002 (`CR-0002.optimisable-capabilities.yaml`; runtime copy in `asmh/core/contracts/`);
CR-0003 (`CR-0003.config.schema.json`; runtime copy `asmh/core/contracts/config.schema.json`).
CR-0004 (`CR-0004.config-floors.yaml`; runtime copy `asmh/core/contracts/`); CR-0005
(`CR-0005.eval-manifest-public-dev.json`; runtime copy `asmh/schemas/overlays/`).
CR-0025 (`CR-0025.nfr-pr-06-classification.md`); CR-0026 (`CR-0026.regression-observation.md`); CR-0027
(`CR-0027.k2-t07-rejection-limit.yaml`; runtime copy `asmh/core/contracts/`, byte-identical).
