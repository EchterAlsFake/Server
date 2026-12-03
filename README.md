# Porn Fetch Server

> [!CAUTION]
> This repository is almost 100% AI-generated. Guys, if I were to do all this myself too,
> I would probably run out of time in my life before publishing my first app. Going to school, writing the final exams,
> while running a commercial site and doing fun side projects isn't possible without AI.

This Flask service powers the [Porn Fetch website](https://pornfetch.to), release
metadata and downloads, documentation, license purchases, and the public
development checklist.

## Quick start

The project requires Python 3.14 or newer and uses [uv](https://docs.astral.sh/uv/) for dependency management.

```bash
uv venv --python 3.14
uv sync
cp deploy/server.env.example .env
.venv/bin/python -m flask --app main db upgrade
.venv/bin/python main.py
```

The development server listens on `127.0.0.1:8000`. At minimum, set `SECRET_KEY`, `CHECKLIST_AUTH`, and the Keygen settings in `.env` before exercising authenticated or license-related flows.

Run the automated checks with:

```bash
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m compileall -q main.py pf_server docs/build.py api_tests.py
```

Rebuild the generated API documentation with:

```bash
.venv/bin/python docs/build.py
```

The documentation builder replaces `docs/dist/`; edit `docs/content/`, `docs/template.html`, or `docs/index_template.html`, not generated pages directly.

## Repository layout

| Path | Purpose |
| --- | --- |
| `main.py` | Flask application factory and WSGI entry point |
| `pf_server/` | Routes, configuration, models, and services |
| `templates/`, `static/` | Website templates and assets |
| `migrations/`, `tests/` | Database migrations and regression tests |
| `docs/content/`, `docs/build.py` | Public documentation source and builder |
| `docs/mcp-docs/`, `mcp_service/` | Public API knowledge and MCP service |
| `license_client/` | Reusable license client |

## Contributor references

- [Agent instructions and internal documentation lookup](AGENTS.md)
- [Deployment runbook](deploy/OPERATIONS.md)
- [Website download publishing](docs/WEBSITE_DOWNLOADS.md)
- [Provider reference snapshots](docs/provider_api/README.md)

## License

See [LICENSE](LICENSE).
