# Contributing

## Before starting

- Use a dedicated branch for each change.
- Keep pull requests focused.
- Add tests for behavior changes.
- Never commit secrets, private keys, database dumps, or real patient data.
- Treat test fixtures as synthetic data.

## Local setup

1. Install Python 3.12 and Docker with Compose.
2. Copy `.env.example` to `.env` and replace every placeholder. Passwords must be letters and digits only.
3. Install the runtime and test dependencies:

       python -m pip install -r requirements.txt pytest pyyaml ruff

4. Start PostgreSQL and run the test suite with the owner connection described in `README.md`
   (`TEST_ADMIN_URL`). The tests create and drop their own databases.

## Required checks

Run these before opening a pull request:

    pytest -q tests
    docker build -t cybrot-soc-core-local .
    docker compose config -q

Lint and format are reported by CI but are not yet blocking. To check them locally, run:

    ruff check .
    ruff format --check .

## Pull-request requirements

- Explain the problem and the proposed solution.
- Document configuration or API changes in `README.md`.
- Preserve tenant isolation and PostgreSQL row-level security.
- Preserve deny-by-default authorization and audit behavior.
- Keep lab endpoints disabled unless the change is explicitly tested on synthetic data.
- Do not add inline `<script>`, `<style>`, `on*=` handlers or `style=` attributes to `static/`.
  `tests/test_static_csp.py` fails if one appears.
