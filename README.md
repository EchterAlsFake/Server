# Porn Fetch Server

> [!CAUTION]
> This repository is almost 100% AI-generated. Guys, if I were to do all this myself too,
> I would probably run out of time in my life before publishing my first app. Going to school, writing the final exams,
> while running a commercial site and doing fun side projects isn't possible without AI.

This Flask service powers the [Porn Fetch website](https://pornfetch.to), release
metadata and downloads, license purchases, and the public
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
.venv/bin/python -m compileall -q main.py pf_server api_tests.py
```

## Where user data goes

| User action | Public implementation |
|---|---|
| Send a report or timing from a GlitchTip-enabled build | [Consent, payload and transport](https://github.com/EchterAlsFake/Porn_Fetch/blob/master/src/shared/error_reporting.py) |
| Send a diagnostic report from an older build | [HTTP handler](deploy/pocketbase/pb_hooks/error_log.pb.js), [database migrations](deploy/pocketbase/pb_migrations), [report format](deploy/pocketbase/README.md) |
| Visit the website or request a download | [Request analytics](pf_server/aggregate_analytics.py), [report export](pf_server/website_analytics_bundle.py), [retention and aggregation](docs/ANALYTICS.md) |
| Buy or activate a license | [Payment routes](pf_server/payment_routes.py), [license handling](pf_server/keygen_service.py), [database models](pf_server/models.py), [schema migrations](migrations/versions) |
| Check for an update | [Update routes](pf_server/update_routes.py) and [release catalog](pf_server/website_releases.py) |
| Look up how requests are logged | [Application logging](pf_server/logging_config.py) and [country lookup middleware](pf_server/country_service.py) |

A detailed Porn Fetch error report can contain a traceback and the full failing video URL. The deployed PocketBase handler stores the submitted message verbatim. On 2 December 2026 its hook and migration hashes matched the public files linked above. That handler contains no automatic expiry job. GlitchTip-enabled builds send directly to the self-hosted project after a fresh opt-in. Error events and transactions are configured for 90 days of retention.

The [release intake service](release_service/release_intake.py) validates CI publications, and the [commercial licensing ledger](deploy/keygen/commercial.rb) shows which identifiers the licensing database retains.

The public documentation site and MCP service are maintained in [API_Docs](https://github.com/EchterAlsFake/API_Docs). Flask also serves a generated snapshot for existing documentation URLs. The source revision for that snapshot is recorded in [docs/site-source.txt](docs/site-source.txt).

## Repository layout

| Path | Purpose |
| --- | --- |
| `main.py` | Flask application factory and WSGI entry point |
| `pf_server/` | Routes, configuration, models, and services |
| `templates/`, `static/` | Website templates and assets |
| `migrations/`, `tests/` | Database migrations and regression tests |
| `docs/dist/` | Published documentation snapshot |
| `release_service/` | CI release intake and validation |
| `license_client/` | Reusable license client |

## Contributor references

- [Agent instructions and internal documentation lookup](AGENTS.md)
- Production configuration and deployment runbooks are maintained in the private infrastructure repository.
- [Website download publishing](docs/WEBSITE_DOWNLOADS.md)
- [Provider reference snapshots](docs/provider_api/README.md)

## License

See [LICENSE](LICENSE).
