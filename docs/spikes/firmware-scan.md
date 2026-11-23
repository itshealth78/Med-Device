# Spike: Syft on stripped firmware

Status: pending: needs a real stripped firmware image from the founder.

No real firmware has been scanned yet. The adapter (`src/fda_sbom/inputs/syft_adapter.py`)
is tested only against a fake runner. Firmware-derived components enter as
`scanned_low` and are flagged for confirmation.

## To measure once an image is available
- Components found vs. known: compare Syft's output to the developer's real bill of materials (RTOS, bootloader, TLS/crypto, vendor SDKs).
- Version accuracy: for each found component, is the version correct, wrong, or missing?
- False positives: components reported that are not in the image.
- Misses on vendored or patched code (e.g. a renamed RTOS), and runtime and output size.
- Conclusion: is binary scanning worth keeping in v1, or are the questionnaire and source scan enough?
