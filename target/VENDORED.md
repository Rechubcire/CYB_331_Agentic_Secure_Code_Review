# Vendored: OWASP Juice Shop v20.4.0

`juice-shop/` is an unmodified copy of OWASP Juice Shop **v20.4.0**
(https://github.com/juice-shop/juice-shop/releases/tag/v20.4.0), MIT-licensed — see `juice-shop/LICENSE`.

Removed from the upstream release, since they only apply to Juice Shop's own maintainers:
- `.github/` — upstream CI workflows (so they never run in this repo)
- upstream AI-coding-assistant instruction files (`AGENTS.md`, `.ai/` and editor pointer folders)

**Rule:** nobody edits anything under `target/` — not by hand, not by the agents.
All patching happens in the gitignored `work/juice-shop/` copy.
