# REA++: IDA / Ghidra for AI agents

REA++ is a source fork of [morluto/rea](https://github.com/morluto/rea).
It adds a validated `choose_analysis_engine` guided workflow to the existing
MCP prompts and `guided_workflows` tool. Analysis still uses REA's existing
provider registry, lifecycle, errors, and evidence. The bundled IDA Assist facade
also translates seven read-only operations and supports REA's existing private
worker lifecycle for automatic IDA startup. It does not grant capabilities an
engine does not have.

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

1. Use the installed IDA Pro and Assist plugin. Manual binary opening is not
   required with the automatic registration below.
2. Copy [examples/ida-assist.mcp.json](../examples/ida-assist.mcp.json) to a local
   configuration file. Set `command` to the installed Python executable and the
   first `args` value to this checkout's `bridge/ida-assist/rea_ida_assist.py`.
   Keep `--launch`, and set the `--ida` argument to the installed `ida.exe`.
   Python uses only its standard library. The adapter finds `assist.exe` beneath
   `%APPDATA%`; add `--assist` and its absolute path for another installation.
3. Point `REA_IDA_MCP_CONFIG` to that file in the REA++ MCP environment, together
   with `GHIDRA_INSTALL_DIR` and `JAVA_HOME`. Use Ghidra 12.2+ and the full JDK
   required by the installation; Ghidra 12.2 requires JDK 25+.
4. Call `open_binary` with the desired original input and `provider_id: "ida"`,
   then an analysis tool such as `analyze_function`. Route opening is lazy:
   the first analysis request creates the worker and opens the input automatically.
5. REA creates and verifies a private input copy; the facade starts a separate
   `ida.exe -A`, selects its Assist database by process ID and input hash, and waits
   for automatic analysis. Switching targets or calling `close_binary` releases
   this owned process and the private workspace. Existing IDA sessions stay open.

The facade serves `list_funcs`, `lookup_funcs`, `find_regex`, `decompile`,
`disasm`, `callees`, `xrefs_to` and the input-identity metadata resource.
It pins the Assist database identity after selection, reports the input SHA-256,
and rejects write/debug/lifecycle operations. Function and string queries page
through SQL; upstream requests have a bounded timeout. Closing REA releases
the adapter and its own Assist bridge process.

The automatic registration uses `mode: "headless"`, omits `protocol`, and passes
`--launch` over stdio. The facade implements the supervisor's `idb_open`,
`idb_list`, `idb_close`, and `server_health` alongside the native reads. Here the
private worker is the normal GUI `ida.exe -A` automated in a hidden process;
it is not idalib or `idat.exe`. The startup/analysis wait defaults to 120 seconds
and can be set with `--startup-timeout` (up to 600 seconds). Choose a registration
and MCP-client request timeout long enough for the selected startup budget.
For Codex, a per-server `tool_timeout_sec = 300` accommodates the example budget.

#### Verify the connection

| What you see                                        | What to check                                                                                                                                                                  |
| --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| No IDA window                                       | Automatic mode hides the private `ida.exe -A` window. For a visible database use the attached registration below.                                                              |
| `IDA Assist: Skipping initialization in batch mode` | Check `--ida` and `REA_IDA_EXECUTABLE`. Select the installed GUI `ida.exe`. The console executables `idat.exe` and `idat64.exe` are rejected.                                  |
| An IDA log or an MCP tool listing                   | Check `binary_session` after opening. Confirm the IDA binding and the selected input SHA-256. A standalone batch run cannot confirm an Assist connection.                      |
| Analysis timeout                                    | Report the elapsed time, last confirmed binding and any partial results. Distinguish the worker startup limit from the registration and client request deadlines.              |
| A platform error from an unrelated tool             | Check each provider separately. For example, a Linux-only ELF layout reader can be unavailable on Windows while `inspect_go_binary` can still read embedded Go build metadata. |

When reporting a comparison, identify the engine and mode, input hash, analysis
completion and sample size. Keep partial function counts separate from final
counts. A successful decompiler call alone does not establish correctness.

#### Attach to a visible database

For manual attachment, use [the attached registration](../examples/ida-assist-attached.mcp.json):
`mode: "attached"`, `protocol: "native"`, without `--launch`. That mode expects
an already-open binary. With several databases, pass `--database` and an
unambiguous Assist database name/hash. Manual mode never saves or closes the GUI.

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
records both outcomes; that attached-mode run passed six Python facade tests.

### Automatic-start verification

The [automatic-start receipt](verification/rea-plus-plus-autolaunch-windows.json)
records two fresh PE AMD64 inputs with different hashes, neither opened manually.
One MCP session analyzed A, switched to B with a new owned IDA process, then
closed. It checked the reported process IDs, SHA-256, nonempty pseudocode, paths
with spaces, cleanup of both workers and private workspaces, and preservation
of the original user IDA process and input. Unit checks also cover failed startup,
missing mesh readiness, identity mismatch, foreign-session refusal and cleanup retry.
The current Python suite passes 16 checks. A missing IDA executable is also
refused without spawning a worker or leaving pending cleanup.

## Attribution

Upstream REA is MIT licensed; [LICENSE](../LICENSE) and
[third-party notices](../THIRD_PARTY_NOTICES.md) remain applicable. See the
[preserved upstream README](../README.upstream.md) for the original project,
features and onboarding.
