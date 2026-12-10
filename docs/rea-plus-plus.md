# REA++: IDA / Ghidra for AI agents

REA++ is a source fork of [morluto/rea](https://github.com/morluto/rea).
It adds a validated `choose_analysis_engine` guided workflow to the existing
MCP prompts and `guided_workflows` tool. Analysis still uses REA's existing
provider registry, lifecycle, errors, and evidence. The bundled IDA Assist facade
also translates seven read-only operations into the existing attached IDA
native profile. It does not grant capabilities an engine does not have.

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
the placeholder paths and engine environment values. The original `npx rea-agents setup` and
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

### Connect IDA Assist on Windows

1. Open the intended binary in IDA, let automatic analysis finish, and open
   Assist. Keep the existing direct Assist MCP registration available.
2. Copy [examples/ida-assist.mcp.json](../examples/ida-assist.mcp.json) to a local
   configuration file. Set `command` to the installed Python executable and the
   first `args` value to this checkout's `bridge/ida-assist/rea_ida_assist.py`.
   Python uses only its standard library. The adapter finds `assist.exe` beneath
   `%APPDATA%`; add `--assist` and its absolute path for another installation.
3. Point `REA_IDA_MCP_CONFIG` to that file in the REA++ MCP environment, together
   with `GHIDRA_INSTALL_DIR` and `JAVA_HOME`. Use Ghidra 12.2+ and the full JDK
   required by the installation; Ghidra 12.2 requires JDK 25+.
4. If several IDA databases are open, append `--database` and an unambiguous
   database name or hash from Assist `list_databases` to the adapter's `args`.
   Omission uses Assist's single-database routing. Ambiguity is an error.
5. In REA++, open the same input binary with `provider_id: "ida"`, or select
   `"ghidra"` for Ghidra's private analysis. Verify `binary_session` afterwards.

The facade serves `list_funcs`, `lookup_funcs`, `find_regex`, `decompile`,
`disasm`, `callees`, `xrefs_to` and the input-identity metadata resource.
It pins the Assist database identity after selection, reports the input SHA-256,
and rejects write/debug/lifecycle operations. Function and string queries page
through SQL; upstream requests have a bounded timeout. Closing REA releases
the adapter and its own Assist bridge process; the attached IDA database stays open.

The registration uses `mode: "attached"`, `protocol: "native"`, and stdio.
It is a data-compatible facade, not the upstream ida-free-mcp plugin or the
Hex-Rays headless `hexrays` profile. The target must already be open in IDA.

Switching target/provider can discard ephemeral edits. REA's attached IDA
contract leaves the user's GUI database open and does not save it. The direct
IDA guide used outside REA may have different capabilities; do not transfer
that authority to the REA adapter.

## Verification scope

The MCP regression exercises workflow discovery, prompt/tool rendering
parity, `ida`/`ghidra`/`auto` and omitted choices, invalid-choice rejection, and
the absence of analysis during rendering. Existing provider-selection tests
cover routing independently. These tests do not establish that a new AI model
will follow the guidance or that a local Ghidra/IDA installation is available.
Real engine execution requires separate provider verification. The Python facade
has standard-library tests under `bridge/ida-assist`; run them with
`python -m unittest discover -s bridge/ida-assist -p 'test_*.py'`.

### Verified Windows run

On 2026-12-11 the source-built Windows x64 addon passed its ABI, PE and SHA-256
checks, and `npm run build:cached` completed all three tasks. One real stdio MCP
session switched **IDA Assist → Ghidra 12.2 → IDA Assist**, reading the same
PE AMD64 input and obtaining nonempty pseudocode for `0x140001000` from each
engine. Provider bindings, input hashes and reported pseudocode availability
were checked. A different input hash was refused during IDA analysis without
switching to Ghidra; the attached IDA process and original input remained open.

See the [sanitized verification receipt](verification/rea-plus-plus-windows.json).
The sample was a self-built .NET native apphost: this verifies its native wrapper,
not C# body decompilation or arbitrary architecture support. `auto` remains agent
guidance; this run verifies real explicit engine switches, not an AI-model trial.

The focused Node checks passed 87 tests with one upstream 40-registration stress
case exceeding its default 30-second deadline on Windows. Its isolated recheck
with a 120-second deadline passed all assertions in 49.95 seconds. The receipt
records both outcomes; the Python facade checks passed all six tests.

## Attribution

Upstream REA is MIT licensed; [LICENSE](../LICENSE) and
[third-party notices](../THIRD_PARTY_NOTICES.md) remain applicable. See the
[preserved upstream README](../README.upstream.md) for the original project,
features and onboarding.
