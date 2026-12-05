![winapi-surface-auditor banner](assets/banner.svg)

# winapi-surface-auditor

[![CI](https://github.com/gravion-ux/winapi-surface-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/gravion-ux/winapi-surface-auditor/actions/workflows/ci.yml) [![CodeQL](https://github.com/gravion-ux/winapi-surface-auditor/actions/workflows/codeql.yml/badge.svg)](https://github.com/gravion-ux/winapi-surface-auditor/actions/workflows/codeql.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)


Defensive code-review tool that scans C/C++ source for Windows API usage
patterns associated with cross-process injection, input interception and
legacy process creation — and explains the safer alternative for each hit.

Built as applied coursework: understanding offensive API surface is what
makes the defensive review possible. This tool is for reviewing code you
own or are authorised to audit. It contains no exploit code.

## Install

```bash
pip install -e .
```

Requires Python 3.11+.

## Usage

```bash
winapi-surface-auditor src/*.cpp
winapi-surface-auditor main.cpp --format json
```

Each finding reports the API, category, severity, line, why the pattern is
risky, and a safer alternative (for example, documented IPC instead of
cross-process memory writes).

## Tests

```bash
pytest
```

## License

MIT

## How it works

The scanner walks each source file line by line against a catalogue of
Windows API patterns grouped by category (cross-process memory access,
input interception, legacy process creation). Every hit reports the API,
category, severity, line number, why the pattern is risky, and a safer
alternative, so a reviewer can act on the finding without guessing.

## Scope and limitations

- Static pattern matching only: the tool never compiles or executes the
  code it scans, so it cannot confirm runtime behaviour.
- Pattern hits are review prompts, not verdicts; legitimate uses exist
  and a human reviewer makes the final call.
- Use it on code you own or are authorised to audit. It contains no
  exploit code.

## Development

```bash
pip install -e .
pytest
```

CI and CodeQL run on every push and pull request. See
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and
[SECURITY.md](SECURITY.md) for the security policy.
