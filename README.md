# radar-cve

A planned Rust CLI for developers who want to know **which dependencies are affected, where they appear, and which version to consider next**.

**Planning stage.** There is no executable, published crate or installer yet. The commands below illustrate the proposed interface.

| Goal | Proposed command |
| --- | --- |
| Check globally installed tools once | `radar-cve scan` |
| Check a project or workspace | `radar-cve scan ./workspace` |
| Find projects across local disks and include global packages | `radar-cve scan --all` |
| Schedule a weekly check with desktop alerts | `radar-cve install --weekly --day monday --at 09:00` |

The first targets are Windows and Linux. The plan starts with npm, Python, Go and Cargo, then adds MCP discovery and more package managers. The scanner will suggest upgrades and leave changes to the developer.

## What leaves your machine?

Discovery and reporting run locally. **Internet access is required** for advisory lookups. The proposed OSV integration sends package names, ecosystems and exact versions, then looks up advisory IDs. Even a package name can disclose a private project. The design includes exclusions and a local preview before sharing inventory. It excludes source files, file paths, credentials and MCP configuration from requests.

There is no hosted radar-cve service, local vulnerability database, account or telemetry. Scheduled mode will retain a small local configuration and alert history.

## Join the project

- Read the [implementation plan](PLAN.md) and [current handoff](HANDOFF.md).
- Suggest a use case in [Discussions](https://github.com/dongsinhho/radar-cve/discussions) or [open an issue](https://github.com/dongsinhho/radar-cve/issues/new/choose).
- See [how to contribute](CONTRIBUTING.md) for small first tasks, review expectations and the [code of conduct](CODE_OF_CONDUCT.md).
- [Report a security concern privately](SECURITY.md).

Contributions are welcome under the [MIT license](LICENSE).
