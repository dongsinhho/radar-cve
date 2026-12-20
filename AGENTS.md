# Working in radar-cve

- Start each session with [HANDOFF.md](HANDOFF.md), then read the relevant parts of [PLAN.md](PLAN.md) and [CONTRIBUTING.md](CONTRIBUTING.md). Check the working tree and recent commits before editing.
- Follow the current maintainer request. During planning, keep examples clearly labeled and leave implementation untouched. When implementation is requested, use the current milestone and its acceptance criteria.
- Keep public documentation in English. Use synthetic fixtures. Never publish local inventories, credentials, personal paths or MCP configuration. Do not execute project-supplied code to discover packages.
- Distinguish proposed behavior from verified features. Check Markdown links and `git diff --check` for documentation changes. Once the crate exists, follow the Rust checks in the contribution guide.
- At the end of a substantive session, update [HANDOFF.md](HANDOFF.md) with current state, verification, blockers and the next action. Reflect changed product decisions in [PLAN.md](PLAN.md). Keep minor edits free of unrelated churn.
