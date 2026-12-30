# env-audit-cli

hi
[![CI](https://github.com/ariaesm/env-audit-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/ariaesm/env-audit-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#)

A **zero-dependency Python CLI** that catches `.env` drift, missing environment variables referenced in code (`os.getenv`, `os.environ`, `process.env`, `import.meta.env`), and accidental secret leaks in CI/CD.

## Usage

```bash
PYTHONPATH=src python3 -m env_audit.cli . --strict
PYTHONPATH=src python3 -m env_audit.cli . --json
```

## Checks Performed

- **Missing keys** required by `.env.example` or referenced in source code but absent from `.env`.
- **Undocumented keys** present in `.env` or code but missing from `.env.example`.
- **Secret leak patterns** (OpenAI keys, GitHub tokens, AWS access keys, private key headers).

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT © Aria Esmaeilzadeh
