import { expect, vi } from "vitest";
import { observed } from "../../tests/fixtures/analysisExecution.js";
import { mcpTest as it } from "../../tests/support/mcp/mcpFixture.js";
import { PROMPT_CONTRACTS } from "../contracts/promptContracts.js";
import { silentLogger } from "../logger.js";
import { EvidenceMcpServer } from "./EvidenceMcpServer.js";
import { registerServiceTools } from "./serviceToolBindings.js";
import { registerGuidedPrompts } from "./registerPrompts.js";
import { ToolResultDelivery } from "./ToolResultDelivery.js";

it("validates engine choices identically through MCP prompts and tools without starting analysis", async ({
  mcp,
}) => {
  const server = new EvidenceMcpServer(
    { name: "engine-choice-fixture", version: "1" },
    { capabilities: { completions: {} } },
    undefined,
    new ToolResultDelivery(1024 * 1024),
  );
  const execute = vi.fn(async () => observed([]));
  registerGuidedPrompts(server, { execute });
  registerServiceTools(
    server,
    { guidedWorkflows: PROMPT_CONTRACTS },
    { logger: silentLogger },
  );
  const client = await mcp.connect(server);
  const listed = await client.callTool({
    name: "guided_workflows",
    arguments: { action: "list" },
  });
  expect(listed.structuredContent).toMatchObject({
    workflows: expect.arrayContaining([
      expect.objectContaining({ workflow_id: "choose_analysis_engine" }),
    ]),
  });
  for (const arguments_ of [
    {},
    { engine: "ida" },
    { engine: "ghidra" },
    { engine: "auto" },
  ]) {
    const prompt = await client.getPrompt({
      name: "choose_analysis_engine",
      arguments: arguments_,
    });
    const rendered = await client.callTool({
      name: "guided_workflows",
      arguments: {
        action: "render",
        workflow_id: "choose_analysis_engine",
        arguments: arguments_,
      },
    });
    const content = prompt.messages[0]?.content;
    if (content?.type !== "text") throw new Error("missing engine guidance");
    expect(rendered.isError).not.toBe(true);
    expect(rendered.structuredContent).toMatchObject({
      rendered_prompt: content.text,
    });
    expect(content.text).toContain("refresh_candidates: true");
    expect(content.text).toContain("ida.exe -A");
    expect(content.text).toContain("idat.exe");
    expect(content.text).toContain("attached session");
    expect(content.text).toContain("never silently substitute another engine");
    expect(content.text).toContain("analysis_provider_binding");
  }
  for (const engine of ["hydra", "hopper", "IDA", "", "ida; run commands"]) {
    await expect(
      client.getPrompt({
        name: "choose_analysis_engine",
        arguments: { engine },
      }),
    ).rejects.toThrow("engine");
    const result = await client.callTool({
      name: "guided_workflows",
      arguments: {
        action: "render",
        workflow_id: "choose_analysis_engine",
        arguments: { engine },
      },
    });
    expect(result.isError).toBe(true);
  }
  expect(execute).not.toHaveBeenCalled();
});

it("lists and renders without acquiring analysis while native completion can query the provider", async ({
  mcp,
}) => {
  const server = new EvidenceMcpServer(
    { name: "guided-workflow-fixture", version: "1" },
    { capabilities: { completions: {} } },
    undefined,
    new ToolResultDelivery(1024 * 1024),
  );
  const execute = vi.fn(async () => observed(["Notes"]));
  registerGuidedPrompts(server, { execute });
  registerServiceTools(
    server,
    { guidedWorkflows: PROMPT_CONTRACTS },
    { logger: silentLogger },
  );
  const client = await mcp.connect(server);
  const listed = await client.callTool({
    name: "guided_workflows",
    arguments: { action: "list" },
  });
  expect(listed.structuredContent).toMatchObject({ action: "list" });
  const rendered = await client.callTool({
    name: "guided_workflows",
    arguments: {
      action: "render",
      workflow_id: "investigate_feature",
      arguments: { feature: "offline search" },
    },
  });
  expect(rendered.structuredContent).toMatchObject({ action: "render" });
  const refused = await client.callTool({
    name: "guided_workflows",
    arguments: { action: "list", extra: true },
  });
  expect(refused.isError).toBe(true);
  expect(execute).not.toHaveBeenCalled();

  const reply = await client.complete({
    ref: { type: "ref/prompt", name: "investigate_feature" },
    argument: { name: "document", value: "No" },
  });
  expect(reply.completion.values).toEqual(["Notes"]);
  expect(execute).toHaveBeenCalledTimes(1);
});
