# radar-cve handoff

**Current phase:** M0, public planning. **Next milestone:** M1, one-shot CLI. **Implementation status:** awaiting maintainer direction. No Cargo manifest, scanner, scheduled task, binary or release exists in this repository.

## Resume here

1. Read [PLAN.md](PLAN.md) for decisions and acceptance criteria. Check [README.md](README.md) for the public promise.
2. Run `git status --short --branch` and `git log -5 --oneline`. Compare the current tree and open pull requests with this summary. Preserve uncommitted work.
3. If the maintainer requests planning only, stay in documentation. A subsequent explicit request to implement is sufficient to proceed.

## Decisions to preserve

- Use the name `radar-cve`. Build in Rust for Windows and Linux. Keep the project public, MIT-licensed and contributor-friendly.
- Offer one-shot global, directory and opt-in full-disk scans. Add daily, weekly and monthly scheduling with native alerts later.
- Internet is required. Discover locally, exclude private data before requests and query online advisory providers. No vulnerability database, mirror, always-on daemon, analytics or hosted backend.
- Recommend upgrade versions where evidence supports them. Leave package changes to the user.
- Defer OS-level scanning. Docker can be proposed by contributors. Treat WinGet applications separately from OS vulnerability coverage.

## Current work and verification

The foundation includes project documentation, contribution and moderation guidance, private security reporting, issue templates and a pull request template. Examples are proposals. There are no Rust tests to run yet. Keep personal inventory, local experiments and real credentials out of commits.

Repository settings to preserve are public visibility, default branch `main`, Issues, Discussions, forks and private vulnerability reports. Check the [repository](https://github.com/dongsinhho/radar-cve) for live settings and current work.

## Next work when implementation is requested

1. Review open decisions in section 10 of the plan. Start with Rust toolchain support and privacy behavior for unknown package origins.
2. Create a small binary crate with the proposed CLI, explicit argument conflicts and synthetic tests. Keep discovery independent from providers.
3. Deliver the npm example end to end with fixture inputs and a mock provider. Demonstrate exclusion, deduplication, incomplete results and upgrade advice. No real personal inventory is needed.
4. Follow the M1 exit gate before expanding discovery or scheduling.

## Keeping this handoff useful

At the end of a substantive session, replace stale status, link the relevant milestone or pull request, record checks actually run and any limitations, then name the next concrete step. Update [PLAN.md](PLAN.md) when decisions change. Keep the handoff short and safe to publish. Use Git history for the full change log.
