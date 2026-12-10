# Contributing

This guide covers development from a source checkout. For an overview, see
the [README](README.md); for the design, see [docs/architecture.md](docs/architecture.md).

## Set up a checkout

Create an environment with Python 3.12 or newer. Python's OpenSSL must support
MLKEM768 (OpenSSL 3.5 or newer) to run the PQC tests.

Windows PowerShell:

```powershell
git clone https://github.com/lagosantol/mtls-demo-helper.git
cd mtls-demo-helper
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

Linux/macOS:

```bash
git clone https://github.com/lagosantol/mtls-demo-helper.git
cd mtls-demo-helper
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

`requirements.txt` lists all dependencies, including the optional MQTT broker
used by the MQTT service.

## Repository layout

- `src/mtls_demo_helper/`: the package.
  - `config/`: YAML configuration.
  - `pki/`: certificate authorities, issuance and profiles.
  - `services/`: TLS/mTLS services and their manager.
  - `web/`: administration console and CA download.
  - `cli.py`: `mtls-demo-helper` entry point.
- `tests/`: automated tests.
- `examples/`: example configuration.
- `docs/`: design documentation.
- `pyproject.toml`: package metadata and entry points.

## Run tests

Tests use temporary directories and localhost. Run the classical and the PQC
tests in separate processes: the OpenSSL group policy is process-wide.
Do not set a strict PQC `OPENSSL_CONF` while installing dependencies; it can
prevent connections to PyPI.

```powershell
python -m pytest -v -m "not pqc"
```

The PQC policy files are introduced with the TLS layer in phase 1; CI will then
run the PQC suite with the isolated policy.

## Propose a change

Create a branch, include tests and documentation where appropriate, run the
relevant tests, and open a pull request. CI runs the tests on Python 3.12 and
3.14, on Linux and Windows.

## Build and publish (maintainers)

```bash
python -m pip install build twine
python -m build
python -m twine check dist/*
```

Build from a clean checkout. GitHub Actions publishes to PyPI when a GitHub
Release is published; pushes and pull requests do not publish. Update the
version in `pyproject.toml` and `src/mtls_demo_helper/__init__.py` first.

The PyPI Trusted Publisher must be configured for owner `lagosantol`,
repository `mtls-demo-helper`, workflow `workflow.yml` and environment `pypi`.
See the [PyPI Trusted Publishers documentation](https://docs.pypi.org/trusted-publishers/).
