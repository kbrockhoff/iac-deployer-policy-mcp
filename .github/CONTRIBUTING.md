# Contributing

Thank you for your interest in contributing to the data product AI-DLC tools.
This repository holds `dpspec`, a command-line tool that lints, tests, and
translates data product specifications written in ODPI ODPS, Bitol ODPS, and
ODCS. Real data products live in their own repositories and use this tooling.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [Making Changes](#making-changes)
- [Testing](#testing)
- [Submitting Changes](#submitting-changes)
- [Style Guidelines](#style-guidelines)
- [Reporting Issues](#reporting-issues)

## Code of Conduct

This project adheres to a code of conduct. By participating, you are
expected to uphold this code. Please be respectful and constructive in
all interactions.

## Getting Started

1. Fork the repository on GitHub
2. Clone your fork locally
3. Create a new branch for your changes
4. Make your changes
5. Test your changes
6. Submit a pull request

## Development Setup

### Prerequisites

- [Python](https://www.python.org/downloads/) 3.12 or later
- [uv](https://docs.astral.sh/uv/)
- Git

No cloud credentials are needed to develop, lint, or run the tests.

### Local Development

1. Clone your fork:

   ```bash
   git clone https://github.com/YOUR-USERNAME/data-product-aidlc-tools.git
   cd data-product-aidlc-tools
   ```

2. Install the workspace and its development tools:

   ```bash
   uv sync
   ```

3. Create a new branch:

   ```bash
   git checkout -b feat/your-feature-name
   ```

4. Run the CLI from the workspace:

   ```bash
   uv run dpspec --help
   uv run dpspec lint examples
   ```

## Making Changes

### Types of Contributions

- **Bug fixes**: Fix issues or unexpected behavior
- **Lint rules**: Add or refine checks on specifications
- **Translators**: Improve the AWS lakehouse or dbt translators, or add a target
- **Documentation**: Improve README, specs, examples, or finding messages
- **Tests**: Add or improve test coverage

### Spec-Driven Development

New features start with a specification. Each feature has a directory under
`specs/<feature>/` holding, in order:

1. `intent.md`: the problem, goals, and non-goals
2. `spec.md`: user stories, numbered requirements (FR, NFR), and success criteria
3. `plan.md`: architecture, project structure, and phases
4. `research.md`: answers to the plan's research items

Work is tracked as [beads](https://github.com/gastownhall/beads) issues with
`bd` rather than a task list in the repository. Run `bd prime` for the
workflow and `bd ready` to find work. Reference the bead in commits, for
example `Refs: dptools-f9n.3.2`.

Include spec changes in the same pull request as the implementation. Bug
fixes and small changes that don't change behavior don't need a spec change.

### Adding or Changing a Lint Rule

1. Register the rule in `packages/dpspec/src/dpspec/rules/registry.py` with a
   new ID in the right family. IDs are never reused; retire a rule instead of
   deleting it.
2. Implement the check in the family's module under `rules/`. Every finding
   needs a location with a line and a suggested fix where one exists.
3. Add a case to `tests/mutation/cases.yaml` that is caught by exactly the new
   rule. The suite fails if a registered rule has no case.
4. Regenerate the reference pages with `uv run python tools/gen_docs.py --write`.

### Releasing

Releases are automated with [release-please](https://github.com/googleapis/release-please).
On every push to `main`, it updates one release pull request that bumps the
version and `CHANGELOG.md` of each package with releasable commits, based on
their Conventional Commit types: before 1.0, `feat` bumps the minor version,
`fix` the patch, and a breaking change (`!`) the minor. A follow-up job
refreshes `uv.lock` on that pull request.

Merging the release pull request tags each package as `<package>-v<version>`
and creates its GitHub Release. `release.yml` then runs CI and the
performance job, builds and smoke-tests the wheels, attests them, and
attaches them with `SHA256SUMS` to the release, and finally uploads the same
files to PyPI with trusted publishing from the `pypi` environment. Do not create release tags or
edit versions by hand; configuration is in `release-please-config.json` and
`.release-please-manifest.json`.

Maintainers set this up once:

- Add the repository secret `RELEASE_PLEASE_TOKEN`, a fine-grained personal
  access token or GitHub App token for this repository with **Contents**,
  **Pull requests**, **Issues** and **Workflows** read and write (Workflows:
  the release pull request bumps `.github/workflows/authz-*.yml`). It is required: the
  release workflow fails without it. With the default `GITHUB_TOKEN`, CI
  would never run on the release pull request, because GitHub does not start
  workflows for pull requests and commits created with that token.
- Enable **Allow GitHub Actions to create and approve pull requests** under
  Settings, Actions, General.

### Upgrading a Pinned Standard

The official schemas are vendored unmodified. To upgrade one, change its
commit and checksum in
`packages/dpspec/src/dpspec/schemas/official/sources.json`, then run:

```bash
python tools/vendor_schemas.py --update
python tools/build_strict_schemas.py --write
```

Review the diff of the generated strict profile as part of the change.

## Testing

### Running Checks

These are the checks CI runs:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
python tools/vendor_schemas.py
python tools/build_strict_schemas.py
uv run dpspec lint examples
uv run dpspec translate examples --check
uv run dpspec test examples
uv run python tools/gen_docs.py             # reference pages are current
uv run python tools/validate_targets.py examples   # needs terraform and network access
```

After changing a translator, run `uv run dpspec translate examples` and commit
the regenerated files under `examples/*/generated/` with the change.

### Test Structure

- `tests/unit/`: unit tests for the loader, rules, configuration, and CLI
- `tests/mutation/`: one fault per case on a copy of `examples/`, each caught
  by exactly the intended rule
- `examples/`: fictional products used by tests and documentation. They must
  always lint clean

Tests run offline. Tests that need git use a local repository created in a
temporary directory, isolated from your git configuration.

## Submitting Changes

### Pull Request Process

1. **Update documentation**: Keep `specs/`, examples, and finding messages in
   step with the change
2. **Add tests**: Include tests for new behavior
3. **Follow conventions**: Use the established code style and patterns
4. **Use Conventional Commits**: Commit messages and the PR title follow
   [Conventional Commits](https://www.conventionalcommits.org/)
   (`type(scope): description`, `!` for breaking changes); release notes and
   versions are generated from them
5. **Fill out the PR template**: Complete every section, including the
   validation checklist

Changes to commands, flags, JSON output, exit codes, or rule IDs are breaking
for the reusable workflow and for agents that parse the output.

### Review Process

1. Automated checks will run on your PR
2. A maintainer will review your changes
3. Address any feedback or requested changes
4. Once approved, your PR will be merged

## Style Guidelines

### Python Code Style

- Format and lint with `ruff`, with a line length of 100
- Type-check with `pyright`; the `dpspec` package is checked in strict mode
- Keep output deterministic: sort what you iterate, and never write
  timestamps or absolute paths into output
- Keep lint offline: only `lint --fetch` and live tests may use the network

### Specification Style

- Specifications stay valid against the official, unmodified schemas
- Platform values (accounts, regions, hosts) go only in `bindings/`
- Secrets never appear anywhere; bindings hold references to them

### Commit Message Format

```text
feat(lint): add LAY012 for retired contracts

- Register LAY012 and add its mutation case
- Document the rule in the spec

Refs: dptools-xxx
```

**Commit types:**

- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `style`: Code style changes (formatting, etc.)
- `refactor`: Code refactoring
- `test`: Adding or updating tests
- `build`: Packaging, dependencies, or CI
- `chore`: Maintenance tasks

## Reporting Issues

### Before Creating an Issue

1. Check existing issues to avoid duplicates
2. Test with the latest version of `dpspec`
3. Reduce the problem to the smallest specification that shows it
4. Remove real personal data, secrets, and account ids from anything you paste

### Issue Types

Use the appropriate issue template:

- **Bug Report**: For reporting bugs or unexpected behavior
- **Feature Request**: For suggesting new features
- **Question**: For usage questions or help
- **Documentation**: For documentation improvements

### Security Issues

Report security issues privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository, not in a public issue.

## Resources

- [ODPI Open Data Product Specification](https://opendataproducts.org)
- [Bitol Open Data Product Standard](https://github.com/bitol-io/open-data-product-standard)
- [Bitol Open Data Contract Standard](https://github.com/bitol-io/open-data-contract-standard)
- [uv documentation](https://docs.astral.sh/uv/)

## Questions?

If you have questions about contributing, feel free to:

1. Open an issue with the "question" label
2. Check existing issues and discussions
3. Review the documentation in `specs/`

Thank you for contributing!
