import { describe, expect, it } from "vitest";
import {
  TOOL_REGISTRY,
  checkApprovalRequirement,
  getGeminiToolDeclarations,
  getPublicToolManifest,
  validateToolCall,
} from "../../server/tools/registry";

describe("Unified Tool Registry", () => {
  it("contains all 35 unique tools synced with Gemini declarations", () => {
    const declarations = getGeminiToolDeclarations();
    const manifest = getPublicToolManifest();
    const ids = TOOL_REGISTRY.map((t) => t.id);

    expect(TOOL_REGISTRY.length).toBe(35);
    expect(new Set(ids).size).toBe(35);
    expect(declarations.length).toBe(35);
    expect(manifest.length).toBe(35);
    expect(declarations.map((d) => d.name)).toEqual(ids);
  });

  it("validates valid arguments and rejects invalid schemas", () => {
    expect(
      validateToolCall("windowsOpenApp", { appName: "WhatsApp" })
    ).toMatchObject({ ok: true, riskTier: "low" });

    expect(
      validateToolCall("windowsOpenApp", { appName: "" }).ok
    ).toBe(false);

    expect(
      validateToolCall("windowsControlVolume", { action: "set", level: 150 }).ok
    ).toBe(false);

    expect(
      validateToolCall("windowsControlVolume", { action: "set", level: 65 })
    ).toMatchObject({ ok: true, parsedArgs: { action: "set", level: 65 } });

    expect(validateToolCall("nonExistentShellExec", { cmd: "rm -rf /" }).ok).toBe(
      false
    );
  });

  it("enforces explicit confirmation metadata on sensitive operations", () => {
    expect(
      checkApprovalRequirement("windowsSystemPower", { action: "shutdown" })
        .required
    ).toBe(true);
    expect(
      checkApprovalRequirement("windowsSystemPower", {
        action: "shutdown",
        confirmed: true,
      }).required
    ).toBe(false);
    expect(
      checkApprovalRequirement("windowsSystemPower", { action: "lock" }).required
    ).toBe(false);

    expect(
      checkApprovalRequirement("windowsManageFile", {
        action: "delete",
        source: "Downloads/test.txt",
      }).required
    ).toBe(true);
    expect(
      checkApprovalRequirement("windowsCloseApp", { appName: "chrome" }).required
    ).toBe(true);
    expect(
      checkApprovalRequirement("windowsCreateItem", {
        itemType: "file",
        location: "Desktop",
        name: "note.txt",
      }).required
    ).toBe(true);
    expect(
      checkApprovalRequirement("forgetUserFact", { keyword: "everything" })
        .required
    ).toBe(true);
    expect(
      checkApprovalRequirement("windowsOpenApp", { appName: "Notepad" }).required
    ).toBe(false);
  });
});
