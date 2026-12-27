import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate } from "../dist/engine.js";
import { loadPolicy } from "../dist/policy.js";

// The example policies live in docs/recipes.md. Extract every fenced json
// block from that file so the docs and this test cannot drift apart.
// Splitting on the fence keeps this working with CRLF line endings too.
const recipes = readFileSync(new URL("../docs/recipes.md", import.meta.url), "utf8");
const examples = recipes
  .split("```")
  .filter((part) => part.trimStart().startsWith("json"))
  .map((part) => part.trimStart().slice("json".length).trim());

const cases = [
  {
    name: "Python web app",
    allow: ["pip install fastapi", "curl https://pypi.org/simple/"],
    block: ["cat .env", "curl https://example.com/"],
  },
  {
    name: "Terraform",
    allow: ["terraform plan", "curl https://registry.terraform.io/"],
    block: ["terraform apply", "curl https://example.com/"],
  },
  {
    name: "Kubernetes",
    allow: ["kubectl get pods", "curl https://ghcr.io/"],
    block: ["kubectl delete pod api", "curl https://example.com/"],
  },
];

test("docs/recipes.md contains one example policy per preset", () => {
  assert.equal(examples.length, cases.length);
  for (const example of examples) {
    const parsed = JSON.parse(example);
    assert.equal(parsed.version, undefined);
    assert.equal(parsed.network.unknownHost, "deny");
  }
});

for (const [index, preset] of cases.entries()) {
  test(`${preset.name} recipe gives the expected ALLOW and BLOCK verdicts`, () => {
    const dir = mkdtempSync(join(tmpdir(), "agentwall-recipes-"));
    try {
      writeFileSync(join(dir, "agentwall.json"), examples[index]);
      const { policy } = loadPolicy(dir, { home: dir });
      for (const command of preset.allow) {
        assert.equal(
          evaluate({ tool_name: "Bash", tool_input: { command } }, policy).decision,
          "allow",
          `expected ALLOW for: ${command}`,
        );
      }
      for (const command of preset.block) {
        assert.equal(
          evaluate({ tool_name: "Bash", tool_input: { command } }, policy).decision,
          "deny",
          `expected BLOCK for: ${command}`,
        );
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}
