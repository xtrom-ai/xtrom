// RuntimeSwapApplier safety . The OS leaves (extract/deploy) are injected so the
// fail-closed ordering is asserted offline: deploy (stage+self-test+atomic swap) only runs after a
// successful extract, and a deploy that throws (self-test failed) leaves the old runtime in place.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdtempSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { RuntimeSwapApplier, type SwapDeps } from "../src/local/appliers.ts";
import type { UpdatePlan } from "../src/local/updater.ts";

const PLAN: UpdatePlan = { mediator: "sdk-ts", version: "0.4.0", url: "u", sha256: "a".repeat(64) };
const tmp = () => mkdtempSync(join(tmpdir(), "xtrom-apply-"));

function deps(over: Partial<SwapDeps> = {}): SwapDeps & { deployed: string[] } {
  const deployed: string[] = [];
  return {
    deployed,
    tmpRoot: tmp(),
    runtimeTarget: join(tmp(), "runtime"),
    extract: (_b, dest) => { mkdirSync(join(dest, "package", "dist"), { recursive: true }); },
    deploy: (src, target) => { deployed.push(`${src}=>${target}`); },
    ...over,
  };
}

test("applies via extract → deploy(atomic swap) and reports success", async () => {
  const d = deps();
  assert.equal(await new RuntimeSwapApplier(d).apply(PLAN, Buffer.from("tgz")), true);
  assert.equal(d.deployed.length, 1);
  assert.ok(d.deployed[0].includes("package" + "/" + "dist"), "deploys the built dist of the package");
});

test("a deploy that fails its self-test (throws) is fail-closed — old runtime kept", async () => {
  const d = deps({ deploy: () => { throw new Error("self-test failed"); } });
  assert.equal(await new RuntimeSwapApplier(d).apply(PLAN, Buffer.from("tgz")), false);
});

test("an extraction failure never reaches deploy", async () => {
  const d = deps({ extract: () => { throw new Error("corrupt tarball"); } });
  assert.equal(await new RuntimeSwapApplier(d).apply(PLAN, Buffer.from("tgz")), false);
  assert.equal(d.deployed.length, 0, "deploy must not run if extraction failed");
});
