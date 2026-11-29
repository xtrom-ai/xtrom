// Real update applier — the OS install step behind updater.Applier.
//
// SECURITY-CRITICAL: by the time this runs, the tarball bytes are ALREADY signature- + hash-verified
// by updater.ts. The applier's only job is to install them WITHOUT ever leaving enforcement broken.
// It reuses the installer's vetted deployRuntime, which stages the new runtime, SELF-TESTS it (spawns
// `node cli version`), and only then does an ATOMIC rename swap — so a bad build can never replace the
// working one (deployRuntime throws, we catch, the old runtime stays). Same safety shape as PipApplier.
//
// The OS leaves (tarball extraction + the swap) are injected so the ordering/guarantees are unit-tested
// offline. Post-decision delivery machinery, never the enforcement verdict.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Applier, UpdatePlan } from "./updater.ts";

export interface SwapDeps {
  /** Extract a verified `.tgz` into destDir (default: system `tar`). */
  extract: (tarball: Buffer, destDir: string) => void;
  /** Stage + self-test + ATOMIC swap of a runtime srcDir into target; THROWS on self-test failure. */
  deploy: (srcDir: string, target: string) => void;
  /** The installed runtime dir the hook loads from (…/runtime/sdk-ts). */
  runtimeTarget: string;
  /** A scratch dir under the tamper-protected home. */
  tmpRoot: string;
}

/** Default extractor: write the verified tarball to disk and let the system `tar` expand it. `tar` is
 *  present on macOS, Linux and Windows 10+ (bsdtar). Never shell-interpolated — execFileSync with an
 *  argv array. The bytes are already hash-pinned, so this only expands trusted content. */
export function systemTarExtract(tarball: Buffer, destDir: string): void {
  mkdirSync(destDir, { recursive: true });
  const tgz = join(destDir, "artifact.tgz");
  writeFileSync(tgz, tarball, { mode: 0o600 });
  execFileSync("tar", ["-xzf", tgz, "-C", destDir], { stdio: "ignore", timeout: 60_000 });
  rmSync(tgz, { force: true });
}

export class RuntimeSwapApplier implements Applier {
  private deps: SwapDeps;
  constructor(deps: SwapDeps) { this.deps = deps; }

  async apply(plan: UpdatePlan, artifact: Buffer): Promise<boolean> {
    const work = join(this.deps.tmpRoot, `upd-${plan.version}-${process.pid}`);
    try {
      rmSync(work, { recursive: true, force: true });
      mkdirSync(work, { recursive: true });
      this.deps.extract(artifact, work);
      // npm packs under a top-level `package/`; the runtime we deploy is its built `dist/` (mirrors the
      // installer's packageRoot()). Fall back to package/ or work/ for non-standard layouts.
      const pkgDist = join(work, "package", "dist");
      const src = existsSync(pkgDist) ? pkgDist
        : existsSync(join(work, "package")) ? join(work, "package") : work;
      this.deps.deploy(src, this.deps.runtimeTarget);   // throws on self-test fail → caught → old runtime kept
      return true;
    } catch {
      return false;                                     // fail-closed
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
}
