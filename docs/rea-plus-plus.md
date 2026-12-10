# REA++: IDA / Ghidra for AI agents

REA++ is a source fork of [morluto/rea](https://github.com/morluto/rea).
It adds a validated `choose_analysis_engine` guided workflow to the existing
MCP prompts and `guided_workflows` tool. Analysis still uses REA's existing
provider registry, lifecycle, errors, and evidence. It does not replace engine
adapters or grant capabilities an engine does not have.

## Use the fork

Use the Node.js version in `.nvmrc` and the npm version in
`package.json#packageManager`, then build this checkout:

```console
npm ci
npm run build:cached
node scripts/rea.mjs mcp
```

Register this checkout's absolute `scripts/rea.mjs` path with your MCP client.
Use [the configuration example](../examples/rea-plus-plus.mcp.json), replacing
both placeholder paths. The original `npx rea-agents setup` and
`npx rea-agents@latest setup` commands remain the upstream onboarding path;
they do not install this fork's changes. No fork npm package is published.

On Windows, a fresh source checkout also needs the native addon built from the
matching source. See [Windows native build prerequisites](../native/windows/README.md).
The current main branch's native contract differs from the published 7.0.0
artifact; copying that older artifact does not satisfy this checkout. Until the
addon is built, the normal `build:cached` lock step and provider-backed Windows
workflows may be unavailable. Target-free workflow rendering can still be tested.
For a memory-constrained TypeScript 7 build, set process-local `GOMAXPROCS=2`
and `GOMEMLIMIT=2GiB`; this does not change Windows system settings.

## Choose an engine

Ask the agent: “Use REA++ and choose IDA or Ghidra for this native binary.
Explain the choice and verify which engine opened it.”

For the MCP `guided_workflows` tool:

```json
{
  "action": "render",
  "workflow_id": "choose_analysis_engine",
  "arguments": {
    "engine": "auto",
    "target_path": "/absolute/path/to/sample",
    "task": "Explain the native startup code"
  }
}
```

Use `ida` or `ghidra` instead of `auto` for a fixed choice. The native MCP
prompt has the same name and argument validation. CLI access:

```console
node scripts/rea.mjs guided-workflows --action render --workflow-id choose_analysis_engine --arguments-json '{"engine":"auto"}' --json
```

Rendering does not execute analysis or switch engines. The agent follows the
guidance with live `binary_session` and `open_binary` calls. Explicit requests
are preserved. With `auto` or an omitted engine, the agent selects only between
IDA and Ghidra using observed readiness and task capabilities, retaining an
already suitable route and otherwise preferring IDA when equally suitable.
General REA automatic routing can select additional providers, so this workflow
uses an explicit `provider_id` after choosing. A failed open does not authorize
a silent replacement or establish a new binding. Verify the resulting state.

## Engine setup and compatibility

| Engine | Required setup                                                                                                                                      |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| IDA    | A REA-supported IDA MCP protocol profile and `REA_IDA_MCP_CONFIG` pointing to its registration JSON. See [IDA provider](providers/ida-provider.md). |
| Ghidra | A supported local Ghidra installation and Java runtime, configured according to [Ghidra provider](providers/ghidra-provider.md).                    |

Readiness is checked rather than inferred from the presence of a configuration
file. Target support remains unknown until there is evidence for that target.
The workflow does not download engines, activate licenses, or alter global
permissions. Existing provider limitations still apply.

**IDA Assist is not the Hex-Rays headless `hexrays` MCP profile.** A working
direct `assist.exe --mcp` connection alone does not establish REA compatibility.
This fork adds engine-selection guidance; it does not add an Assist-to-REA
protocol adapter. Keep an existing direct Assist registration separate unless
a compatible adapter has been implemented and verified.

Switching target/provider can discard ephemeral edits. REA's attached IDA
contract leaves the user's GUI database open and does not save it. The direct
IDA guide used outside REA may have different capabilities; do not transfer
that authority to the REA adapter.

## Verification scope

The added MCP regression exercises workflow discovery, prompt/tool rendering
parity, `ida`/`ghidra`/`auto` and omitted choices, invalid-choice rejection, and
the absence of analysis during rendering. Existing provider-selection tests
cover routing independently. These tests do not establish that a new AI model
will follow the guidance or that a local Ghidra/IDA installation is available.
Real engine execution requires separate provider verification.

## Attribution

Upstream REA is MIT licensed; [LICENSE](../LICENSE) and
[third-party notices](../THIRD_PARTY_NOTICES.md) remain applicable. See the
[preserved upstream README](../README.upstream.md) for the original project,
features and onboarding.
