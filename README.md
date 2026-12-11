<div align="center">

# ✦ REA++

**Choose IDA or Ghidra with your AI agent.**

[![Issues](https://img.shields.io/github/issues/SkrudjReal/rea-plus-plus?style=for-the-badge&color=f0abfc&labelColor=19152e)](https://github.com/SkrudjReal/rea-plus-plus/issues)
[![Pull requests](https://img.shields.io/github/issues-pr/SkrudjReal/rea-plus-plus?style=for-the-badge&label=Pull%20requests&color=a5b4fc&labelColor=19152e)](https://github.com/SkrudjReal/rea-plus-plus/pulls)
[![Stars](https://img.shields.io/github/stars/SkrudjReal/rea-plus-plus?style=for-the-badge&color=c4b5fd&labelColor=19152e)](https://github.com/SkrudjReal/rea-plus-plus/stargazers)
[![Forks](https://img.shields.io/github/forks/SkrudjReal/rea-plus-plus?style=for-the-badge&color=c4b5fd&labelColor=19152e)](https://github.com/SkrudjReal/rea-plus-plus/forks)

[Quick start](#quick-start) · [Features](#features) · [Documentation](docs/rea-plus-plus.md) · [Report an issue](https://github.com/SkrudjReal/rea-plus-plus/issues/new)

</div>

REA++ is a source fork of [morluto/rea](https://github.com/morluto/rea). It adds
an AI workflow for choosing **IDA**, **Ghidra**, or **auto**, using the existing
provider registry. The original CLI, MCP tools, setup paths, and evidence
contracts remain available. This fork is not published as an npm package.

## Quick start

Use the Node.js version in `.nvmrc` and npm version in `package.json#packageManager`:

```console
git clone https://github.com/SkrudjReal/rea-plus-plus.git
cd rea-plus-plus
npm ci
npm run build:cached
node scripts/rea.mjs mcp
```

Register this checkout using the [MCP configuration example](examples/rea-plus-plus.mcp.json).
Then ask your agent: “Use REA++ to choose IDA or Ghidra for this binary and verify the selected engine.”

## Features

| Feature                     | Behavior                                                                                             |
| --------------------------- | ---------------------------------------------------------------------------------------------------- |
| IDA / Ghidra choice         | `choose_analysis_engine` prompt and `guided_workflows` access; validated `ida`, `ghidra`, or `auto`. |
| Availability-aware guidance | Inspect live candidates, preserve an explicit choice, and verify the resulting binding.              |
| Shared routing              | Analysis uses existing `open_binary.provider_id`; rendering itself does not switch engines.          |
| Automatic IDA startup       | Launches a private IDA worker for the selected input and releases it on close or target switch.      |
| Existing REA tools          | Original CLI, MCP, analysis providers and evidence workflows remain available.                       |

IDA and Ghidra must be supplied and configured separately. The bundled read-only
[IDA Assist facade](bridge/ida-assist/rea_ida_assist.py) launches IDA automatically
through REA's private-worker lifecycle. Manual attachment remains optional.
See [setup, examples and limitations](docs/rea-plus-plus.md).

## Documentation

- [REA++ engine selection and MCP setup](docs/rea-plus-plus.md)
- [Guided MCP workflows](docs/getting-started/mcp-prompts.md)
- [IDA provider](docs/providers/ida-provider.md) · [Ghidra provider](docs/providers/ghidra-provider.md)
- [Original REA README](README.upstream.md) · [Development and contributing](CONTRIBUTING.md)

For upstream onboarding, `npx rea-agents setup` and `npx rea-agents@latest setup`
remain available. They install upstream REA rather than this source fork.

## License and attribution

Forked from [morluto/rea](https://github.com/morluto/rea), under the existing
[MIT license](LICENSE). Original attribution and [third-party notices](THIRD_PARTY_NOTICES.md)
are preserved. Commercial analysis tools retain their own terms and capabilities.
See [DISCLAIMER.md](DISCLAIMER.md).
