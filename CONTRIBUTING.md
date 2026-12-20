# Contributing to radar-cve

Anyone can contribute. Documentation, translations, accessibility feedback, platform testing, corrections and scanner proposals are welcome. No CLA, invitation or prior issue is required for a small pull request.

## Good first contributions during planning

- Describe a tricky package layout using made-up names and paths. Include the exact version you expect the scanner to report.
- Review the examples in [PLAN.md](PLAN.md) for missing Windows or Linux behavior.
- Suggest clearer wording for an incomplete scan or a notification with no known fix.
- Draft a test case for two projects sharing a dependency, a private package exclusion or a package restored after an upgrade.

Use [Discussions](https://github.com/dongsinhho/radar-cve/discussions) to compare approaches. For a new ecosystem, explain how to obtain versions without running project code, identify the advisory source, show what would be sent over the network and give one ambiguous example. Docker support is open to community proposals outside the initial milestones.

## Send a pull request

1. Fork the repository, clone your fork and create a topic branch from `main`.
2. Read the [handoff](HANDOFF.md) for the current milestone. Keep each change focused. For significant changes, open a design issue first to avoid duplicate work.
3. Use synthetic examples. Remove real usernames, paths, credentials, private package names and MCP arguments from reports and screenshots.
4. Preview Markdown, check links and run `git diff --check`. There is no Cargo project yet. Once the Rust crate exists, the planned checks are `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings` and `cargo test --locked`.
5. Open a pull request against `main`. Explain the user-visible outcome, verification and any limitations. Drafts are welcome.

Maintainers review scope, correctness, privacy and tests. They update the plan and handoff when project decisions or milestones change. Contributors can submit a typo fix without editing the handoff. Please follow the [code of conduct](CODE_OF_CONDUCT.md).

By contributing, you agree that your contribution is available under the project's [MIT license](LICENSE). Only contribute material you have permission to share. Use [private reporting](SECURITY.md) for security issues.
