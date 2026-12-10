import type { ToolContract } from "./toolContractTypes.js";
import { toolContractMetadata, toolEffects } from "./toolEffects.js";
import {
  guidedWorkflowsInputSchema,
  guidedWorkflowsOutputSchema,
} from "./guidedWorkflowSchemas.js";

/** Standalone contract for lazy CLI registration of `guided-workflows`. */
export const GUIDED_WORKFLOWS_TOOL_CONTRACT = {
  name: "guided_workflows",
  cli: true,
  ...toolContractMetadata("guided_workflows", toolEffects()),
  description:
    "List or render REA's guided workflows, including choose_analysis_engine for an IDA/Ghidra choice (engine: ida, ghidra, or auto). Rendering returns guidance only; it does not inspect targets, start analysis, or change session state.",
  kind: "application",
  inputSchema: guidedWorkflowsInputSchema,
  outputSchema: guidedWorkflowsOutputSchema,
  examples: [
    {
      title: "Choose IDA or Ghidra for native analysis",
      input: {
        action: "render",
        workflow_id: "choose_analysis_engine",
        arguments: { engine: "auto" },
      },
    },
    {
      title: "List the available guided workflows",
      input: { action: "list" },
    },
    {
      title: "Render feature investigation guidance",
      input: {
        action: "render",
        workflow_id: "investigate_feature",
        arguments: { feature: "offline search" },
      },
    },
  ],
} as const satisfies ToolContract;
