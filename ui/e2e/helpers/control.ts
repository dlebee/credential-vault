export type TouchIDAnswer = "approve" | "cancel" | "timeout";

export class ControlAPI {
  constructor(private readonly base: string) {}

  async health(): Promise<{ ok: boolean; seed: string }> {
    return this.get("/__test/health");
  }

  async touchID(answer: TouchIDAnswer): Promise<void> {
    await this.post("/__test/touchid", { answer });
  }

  async touchIDReasons(): Promise<{ requests: { vault: string; reason: string }[] }> {
    return this.get("/__test/touchid");
  }

  async secret(token: string): Promise<void> {
    await this.post("/__test/secret", { token });
  }

  async secretCancel(): Promise<void> {
    await this.post("/__test/secret", { cancel: true });
  }

  async recovery(code: string): Promise<void> {
    await this.post("/__test/recovery", { code });
  }

  async recoveryCancel(): Promise<void> {
    await this.post("/__test/recovery", { cancel: true });
  }

  async advance(duration: string): Promise<void> {
    await this.post("/__test/clock", { advance: duration });
  }

  async prompt(): Promise<{ recoveryCodes: string[]; secrets: unknown[] }> {
    return this.get("/__test/prompt");
  }

  async channel(vault: string, plugin: string, channel: string): Promise<{ port: string; address: string }> {
    const q = new URLSearchParams({ vault, plugin, channel });
    return this.get(`/__test/channels?${q.toString()}`);
  }

  async approveGitHub(): Promise<void> {
    await this.post("/__test/github/approve", {});
  }

  async approveCloudflare(): Promise<void> {
    await this.post("/__test/cloudflare/approve", {});
  }

  /** An administrator's invite: the kvo login line and the one-time code. */
  async kevasoInvite(): Promise<{ line: string; code: string }> {
    return this.post("/__test/kevaso/invite", {});
  }

  /** Every sign-in to the Kevaso cluster ends. */
  async kevasoEnd(): Promise<void> {
    await this.post("/__test/kevaso/end", {});
  }

  async approveEntra(): Promise<void> {
    await this.post("/__test/entra/approve", {});
  }

  private async get(path: string): Promise<any> {
    const res = await fetch(this.base + path);
    if (!res.ok) {
      throw new Error(`GET ${path}: ${res.status} ${await res.text()}`);
    }
    return res.json();
  }

  private async post(path: string, body: unknown): Promise<any> {
    const res = await fetch(this.base + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      throw new Error(`POST ${path}: ${res.status} ${await res.text()}`);
    }
    return res.json();
  }
}
