import { ChildProcess, execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export type Seed = "empty" | "setup-done" | "two-vaults" | "all-plugins" | "recovery";

export type UitestServer = {
  url: string;
  seed: Seed;
  pid: number;
  kill: () => Promise<void>;
};

const repoRoot = path.resolve(__dirname, "../../..");

function uiDirFor(testFile: string): string {
  if (process.env.CV_UITEST_UI) {
    return path.resolve(process.env.CV_UITEST_UI);
  }
  if (path.basename(testFile) === "smoke.spec.ts") {
    return path.resolve(__dirname, "../fixtures/smoke");
  }
  return path.resolve(__dirname, "../../dist");
}

function harnessMeta(): { bin: string; tag: string; snapshots: Record<string, string>; cache: string } {
  const fromEnvBin = process.env.CV_UITEST_BIN || "";
  const fromEnvTag = process.env.CV_UITEST_TAG || "";
  const fromEnvSnaps = process.env.CV_UITEST_SNAPSHOTS || "";
  const fromEnvCache = process.env.CV_UITEST_WAZERO_CACHE || "";
  if (fromEnvBin) {
    return {
      bin: fromEnvBin,
      tag: fromEnvTag,
      snapshots: fromEnvSnaps ? (JSON.parse(fromEnvSnaps) as Record<string, string>) : {},
      cache: fromEnvCache,
    };
  }
  const metaPath = path.resolve(__dirname, "../out/harness.json");
  if (fs.existsSync(metaPath)) {
    const raw = JSON.parse(fs.readFileSync(metaPath, "utf8")) as {
      bin?: string;
      tag?: string;
      snapshots?: Record<string, string>;
      cache?: string;
    };
    if (raw.bin) {
      return {
        bin: raw.bin,
        tag: raw.tag || fromEnvTag,
        snapshots: raw.snapshots || {},
        cache: raw.cache || fromEnvCache,
      };
    }
  }
  throw new Error("CV_UITEST_BIN is not set; global-setup.ts builds cv-uitest");
}

function uitestBin(): string {
  const bin = harnessMeta().bin;
  if (!fs.existsSync(bin)) {
    throw new Error(`cv-uitest binary does not exist: ${bin}`);
  }
  return bin;
}

/**
 * An empty home inside dir: the app reads ~/.gitconfig, ~/.kube and the like,
 * and a test must never see (or shoot) the developer's own. Go's caches live
 * in the home too; the app builds plugins, so they stay where they are.
 */
export function emptyHome(dir: string): Record<string, string> {
  const home = path.join(dir, "home");
  fs.mkdirSync(home);
  const go = ["GOPATH", "GOMODCACHE", "GOCACHE"];
  const at = execFileSync("go", ["env", ...go], { encoding: "utf8" }).split(/\r?\n/);
  return { HOME: home, ...Object.fromEntries(go.map((name, i) => [name, at[i]])) };
}

export async function startUitest(seed: Seed, testFile: string): Promise<UitestServer> {
  const ui = uiDirFor(testFile);
  if (!fs.existsSync(ui)) {
    throw new Error(`UI dir does not exist: ${ui}`);
  }
  const meta = harnessMeta();
  const tag = meta.tag;
  const args = ["-ui", ui, "-seed", seed, "-addr", "127.0.0.1:0"];
  const snap = meta.snapshots[seed];
  if (snap) {
    args.push("-from", snap);
  }
  if (tag) {
    args.push("-tag", tag);
  }
  // Engine tool fetches land in os.TempDir()/cv-tool-<vault>-<tool>. Give
  // each process its own TMPDIR so parallel tests do not clobber each other.
  const tmp = fs.mkdtempSync(path.join("/tmp", "cvut"));
  const child: ChildProcess = spawn(uitestBin(), args, {
    cwd: repoRoot,
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      ...emptyHome(tmp),
      TMPDIR: tmp,
      TMP: tmp,
      TEMP: tmp,
      ...(meta.cache ? { CV_UITEST_WAZERO_CACHE: meta.cache } : {}),
    },
  });

  try {
    const url = await waitForURL(child);
    const pid = child.pid ?? 0;
    return {
      url,
      seed,
      pid,
      kill: async () => {
        await stop(child);
        fs.rmSync(tmp, { recursive: true, force: true });
      },
    };
  } catch (err) {
    await stop(child);
    fs.rmSync(tmp, { recursive: true, force: true });
    throw err;
  }
}

function waitForURL(child: ChildProcess): Promise<string> {
  return new Promise((resolve, reject) => {
    let buf = "";
    let err = "";
    const timer = setTimeout(() => {
      reject(new Error(`cv-uitest did not print CV_UITEST_URL\nstdout: ${buf}\nstderr: ${err}`));
    }, 180_000);
    child.stdout?.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      const line = buf.split(/\r?\n/).find((l) => l.startsWith("CV_UITEST_URL="));
      if (line) {
        clearTimeout(timer);
        resolve(line.slice("CV_UITEST_URL=".length).trim());
      }
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      err += chunk.toString("utf8");
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`cv-uitest exited ${code}\nstdout: ${buf}\nstderr: ${err}`));
    });
  });
}

function stop(child: ChildProcess): Promise<void> {
  return new Promise((resolve) => {
    if (child.exitCode !== null) {
      child.stdin?.end();
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
    }, 3_000);
    child.on("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill("SIGTERM");
    child.stdin?.end();
  });
}
