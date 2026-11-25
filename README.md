# fda-sbom

A drafting aid for software bill of materials (SBOM) packages in FDA premarket cybersecurity submissions.
You give it what you have about your device software (manifests, an existing SBOM, scanner output, documents,
questionnaire answers); it drafts an SBOM with provenance, a gap list, a vulnerability and support-status
assessment, CycloneDX and SPDX exports and an HTML report. It is a drafting aid, not a guarantee of clearance:
you review, own and submit the result. Nothing it produces replaces your own review or regulatory advice.

## Install

Python 3.12.6 or newer.

    python -m venv .venv && . .venv/bin/activate
    pip install -e .

`syft` (<https://github.com/anchore/syft>) is optional: it is only used to scan container, binary or source
uploads. See [docs/local-scanner.md](docs/local-scanner.md) for scanning on your own machine and uploading only
the SBOM.

## Run the web app

Configuration comes from the environment (the full list is in [docs/web-deployment.md](docs/web-deployment.md)).
The required variables are:

    export FDA_SBOM_DATA_DIR=/var/lib/fda-sbom          # jobs, accounts, secret key (created private)
    export FDA_SBOM_TRUSTED_HOSTS=sbom.example.com      # comma separated host names
    export FDA_SBOM_INSECURE_COOKIES=1                  # LOCAL PLAIN-HTTP USE ONLY, never in production

Registration is off by default. Create the first account, then start the server (it listens on
`127.0.0.1:8000`; put a TLS-terminating proxy in front for anything real):

    python -m fda_sbom.web.admin create-user you@example.com    # the password is read from a hidden prompt
    python -m fda_sbom.web

Then open `http://localhost:8000` (with `FDA_SBOM_TRUSTED_HOSTS=localhost` for local use).

## Document extraction with an LLM (off by default)

Uploads of kind `document` can be read by an LLM to extract component names. This sends the document text to
Anthropic or Google Gemini, so it is an operator opt-in: set `FDA_SBOM_LLM_EXTRACTION=1`, choose
`LLM_PROVIDER=anthropic` (default) or `gemini`, and provide `ANTHROPIC_API_KEY` or `GEMINI_API_KEY`. An API key
alone does not enable it. Customers see a notice next to the upload form either way. The outbound hosts and what
is sent to each are listed in [docs/web-deployment.md](docs/web-deployment.md).

## Tests

    pip install -e '.[dev]'
    pytest -q -W error             # default suite
    pytest -q -W error -m slow     # slower end-to-end and boundary tests

## Known v1 limits

- Vulnerability data comes from OSV, which covers public package registries; private or internal packages and
  package types OSV does not index are reported as "not covered", never as clean.
- One process per data directory (rate limits and run bookkeeping are in-process).
- A result over 32 MiB cannot be opened in the web app (summary only); review and exports need a smaller input.
- Finished export bodies are held in memory until the client reads them.
- Data is kept until the customer deletes a job unless the operator schedules `python -m fda_sbom.web.admin
  purge --older-than DAYS`.
- No email verification, billing or password reset flow.
