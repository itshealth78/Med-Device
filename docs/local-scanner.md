# Scanning locally before you upload

This tool drafts a software bill of materials (SBOM) for you to review. You can
run the scanner on your own machine and upload only the resulting SBOM, so your
source code and firmware images never leave your network.

No source code is uploaded: only the SBOM file you choose to upload leaves your machine.

## 1. Install Syft

Syft is an open-source scanner from Anchore. Install it from the official
project: <https://github.com/anchore/syft> (installation docs:
<https://oss.anchore.com/docs/installation/syft/>). Check it works with
`syft version`.

## 2. Produce a CycloneDX JSON file

Each command writes a CycloneDX JSON SBOM to `sbom.json`. Syft reads the target
and does not run it.

Source directory:

```
syft ./my-project -o cyclonedx-json=sbom.json
```

Container image (pulled by name, or point to an image archive file):

```
syft my-registry/my-image:1.2.3 -o cyclonedx-json=sbom.json
```

Firmware or binary file, or a firmware filesystem you have already extracted
into a directory (for example with `binwalk -e`):

```
syft ./firmware.bin -o cyclonedx-json=sbom.json
syft ./firmware-extracted -o cyclonedx-json=sbom.json
```

Scanning a raw firmware image rarely finds much. An extracted filesystem is
better, and neither replaces the questionnaire (see "What scanners miss").

## 3. Inspect the file before you upload it

The SBOM is plain JSON. Read it before it leaves your machine.

```
python -m json.tool sbom.json | less
jq '.components[] | {name, version, purl}' sbom.json
```

Look for:

- Absolute file paths (for example `/home/alice/projects/...`) and build directories.
- Internal hostnames, registry URLs, or customer or project code names in component names, versions, or properties.
- Credentials, tokens, or user names anywhere, especially in `properties` and in image metadata.
- Components that are your own proprietary code, which you may not want to name.

To redact, edit `sbom.json` in a text editor, or remove fields with `jq`. For
example, to drop all `properties` from every component:

```
jq 'del(.components[].properties)' sbom.json > sbom-redacted.json
```

Re-open the result to confirm it is still valid JSON and still lists your
components with names and versions. Upload the redacted file.

## 4. Upload it

In the app, open your job and choose the kind `existing_sbom`, then select the
file. The app reads the components from it like any other SBOM.

## What scanners miss

A scan is a starting point. It commonly misses or mislabels:

- Vendored C and C++ libraries copied into your source tree, which have no package metadata.
- Patched or renamed RTOS and vendor SDKs (FreeRTOS, Zephyr, ThreadX and similar forks).
- Proprietary binary blobs: chipset vendor code, bootloaders, radio stacks, often with no version.
- Statically linked and stripped firmware, where names and versions are removed at build time.
- Any component that carries no package metadata for a scanner to read.

Describe these in the questionnaire in the app. Your own answer (for example
"FreeRTOS 10.4.3 with these patches") is more reliable than a scan. Anything
still unknown is listed as a gap for you to resolve.

## Your responsibility

This tool is a drafting aid. You review every entry, correct it, and own the
submission. The output is not a statement about how any regulator will respond.
