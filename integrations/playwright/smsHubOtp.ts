/**
 * Zero-race TypeScript helper for Playwright / Vitest / Node 18+ E2E OTP testing with SMS Hub.
 *
 * Usage:
 *   const sms = new SmsHubClient(process.env.SMS_HUB_URL!, process.env.SMS_HUB_TOKEN!);
 *   const msg = await sms.withOtp("+15550101234", { sender: "MyApp", extract: "code" }, async () => {
 *     await page.getByRole("button", { name: "Send code" }).click();
 *   });
 *   await page.getByLabel("Verification code").fill(msg.code!);
 */

export interface SmsHubMessage {
  seq: number;
  phone: string;
  sender: string;
  content: string;
  code: string | null;
  category: "otp" | "magic_link" | "security_alert" | "delivery" | "billing" | "general";
  links: string[];
  expires_hint: string | null;
  service_guess: string;
  received_at: number;
}

export interface WaitOtpOptions {
  sender?: string;
  pattern?: string;
  extract?: "any" | "code" | "link";
  timeoutSeconds?: number;
}

export class SmsHubClient {
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token;
  }

  private async getJson<T>(path: string, params?: Record<string, string | number | undefined>): Promise<T> {
    const url = new URL(this.baseUrl + path);
    if (params) {
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
      }
    }
    const res = await fetch(url, {
      headers: { Authorization: `Bearer ${this.token}`, Accept: "application/json" },
    });
    if (!res.ok) {
      throw new Error(`SMS Hub HTTP ${res.status}: ${await res.text()}`);
    }
    return (await res.json()) as T;
  }

  async getCursor(phone: string): Promise<number> {
    const enc = encodeURIComponent(phone);
    const data = await this.getJson<{ seq: number }>(`/api/v1/phones/${enc}/cursor`);
    return data.seq;
  }

  async waitForSms(phone: string, afterSeq: number, opts: WaitOtpOptions = {}): Promise<SmsHubMessage> {
    const enc = encodeURIComponent(phone);
    return this.getJson<SmsHubMessage>(`/api/v1/phones/${enc}/wait`, {
      after_seq: afterSeq,
      sender: opts.sender,
      pattern: opts.pattern,
      extract: opts.extract ?? "code",
      timeout: opts.timeoutSeconds ?? 60,
    });
  }

  async withOtp(phone: string, opts: WaitOtpOptions, trigger: () => Promise<void>): Promise<SmsHubMessage> {
    const cursor = await this.getCursor(phone);
    await trigger();
    return this.waitForSms(phone, cursor, opts);
  }
}
