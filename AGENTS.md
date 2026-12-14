# Porn Fetch Server contributor instructions

For checkout UI changes, read the web UI topic and consult the PSP topic for
any payment behavior the change touches.

<!-- knowledge:begin -->
## Private project knowledge
<!-- knowledge-project: porn-fetch-server -->

For substantial work, open the matching topic with `read_context_file` using
its full path and project prefix. For an unfamiliar task, open
`porn-fetch-server/canonical/project.md` or run a project-scoped `search_knowledge`.
Resume with `get_recent_handoffs`, filtered by branch when known. Read the
`infrastructure` brief for deployment or named-device work. Pass
`include_metadata=true` for direct payment and infrastructure note lookups.
Recheck flagged or unverified notes before relying on them. If the MCP is
unavailable, use the checked-out code and maintained repository docs.

| Task | Private topic path |
| --- | --- |
| Payment processing, checkout, PSPs, webhooks, settlement, licensing, invoices, refunds | `porn-fetch-server/canonical/psp.md` |
| Website UI, templates, checkout presentation | `porn-fetch-server/canonical/web-ui.md` |
| Deploy, migration, worker operation, Keygen, rollback | `porn-fetch-server/canonical/operations.md` |
| Public documentation, downloads, analytics, SEO | `porn-fetch-server/canonical/website.md` |
| Client UI, QML, app settings | `porn-fetch/canonical/ui.md` |

Keep the project index short and use one focused note per topic. Split notes
before 500 words and link related notes by path. Keep long audits and source
material in references. Keep internal notes and work logs out of Git.

After meaningful work, call `save_handoff` for `porn-fetch-server` with changes,
checks and the next action. Keep each field to one or two short sentences.
Include branch and commit when useful. Reuse the UUID on retry. Keep secrets,
transcripts and uncommitted code out. Bring canonical changes to the owner.
<!-- knowledge:end -->

## Changes and releases

- Check the remote default branch and local worktrees before editing. Start each new task in a separate worktree from the current remote base. Resume an existing task from its published commit. Keep unrelated work intact.
- Use the Python patch release in `.python-version`. Run `uv sync --locked` and `uv run --locked python -m unittest discover -s tests`. The [quality workflow](.github/workflows/quality.yml) also runs browser tests, release checks and dependency audits. For the promo project use `npm ci --ignore-scripts` in `porn-fetch-promo`.
- Update dependency inputs and locks together. Keep the Remotion packages on one version. Run the existing audits without weakening thresholds. Use synthetic data for checkout and license tests.
- Review explicit paths and the full branch diff. Publish only with authorization. Verify the remote task SHA against the local commit and report the CI result separately. A published branch still requires review before release. Never use a running service as the source checkout.
