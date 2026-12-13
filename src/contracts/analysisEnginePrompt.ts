import type { PromptContract } from "./promptContracts.js";

/** REA++ guidance uses the existing provider lifecycle without executing it. */
export const ANALYSIS_ENGINE_PROMPT = {
  name: "choose_analysis_engine",
  title: "Choose IDA or Ghidra",
  description:
    "Choose IDA or Ghidra for native analysis, inspect readiness, and explicitly bind the selected engine through open_binary. Rendering this workflow does not switch engines.",
  objective:
    "Use the requested native analysis engine, or choose between IDA and Ghidra from observed readiness and required capabilities, and verify the resulting provider binding.",
  arguments: {
    engine: {
      description:
        "Engine choice: ida, ghidra, or auto. Omission and auto let the agent choose explicitly between IDA and Ghidra; other engines are outside this workflow.",
      required: false,
      choices: ["ida", "ghidra", "auto"],
    },
    target_path: {
      description:
        "Absolute path to the caller's native binary; omit only when the intended target is already open",
      required: false,
    },
    task: {
      description: "Analysis question and capabilities needed for the task",
      required: false,
    },
  },
  steps: [
    {
      tools: ["binary_session"],
      instruction:
        'Inspect binary_session with detail: "complete" and refresh_candidates: true. Read ida and ghidra candidate availability, target support, capabilities and remediation. Availability before opening a target does not establish support for that target. Missing configuration is not readiness. Explain missing prerequisites without installing engines or changing global configuration. A platform restriction on one tool applies only to its provider. Check other requested providers separately.',
    },
    {
      tools: ["open_binary"],
      instruction:
        'For an explicit engine, preserve that choice: provider_id must be "ida" or "ghidra" accordingly. For IDA Assist, use the configured MCP connection. Automatic mode runs a private hidden ida.exe -A. Never substitute idat.exe batch output for an Assist connection. If the user requests a visible GUI, check for an attached session and report when only a hidden worker is configured. For auto or an omitted engine, choose explicitly between available IDA and Ghidra candidates based on the task capabilities; retain the current compatible route, otherwise prefer IDA when both are equally suitable. Explain the reason. Do not forward provider_id: "auto", which may select another REA provider. If neither candidate is suitable, report the observed reasons and remediation instead of claiming an engine was selected.',
    },
    {
      tools: ["open_binary", "binary_session"],
      instruction:
        "Use the caller's target_path or the intended active target and preserve caller-selected format/load options. Do not open an example target or switch an already compatible binding unnecessarily. Switching can discard ephemeral provider edits even if opening later fails; retained Evidence does not restore them. Bind with open_binary and the explicit provider_id, then verify analysis_provider_binding and tool availability with binary_session. A failed open is not a successful switch: report the actual state and never silently substitute another engine. IDA and Ghidra decompilation remains subject to each engine's supported architecture, configuration and available capabilities.",
    },
  ],
} as const satisfies PromptContract;
