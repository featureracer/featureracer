import { createHmac, timingSafeEqual } from "node:crypto";

export function computeWebhookSignature(rawBody: string | Buffer, secret: string): string {
  const mac = createHmac("sha256", secret).update(rawBody).digest("hex");
  return `sha256=${mac}`;
}

export function verifyWebhookSignature(
  rawBody: string | Buffer,
  signatureHeader: string | undefined,
  secret: string | undefined,
): { valid: boolean; reason?: string } {
  if (!secret || secret.length < 8) {
    return { valid: false, reason: "Webhook secret is missing or too short." };
  }
  if (!signatureHeader?.startsWith("sha256=")) {
    return { valid: false, reason: "Missing or malformed X-Hub-Signature-256 header." };
  }

  const providedHex = signatureHeader.slice("sha256=".length);
  if (!/^[0-9a-f]{64}$/i.test(providedHex)) {
    return { valid: false, reason: "Malformed SHA-256 signature digest." };
  }

  const expectedHex = createHmac("sha256", secret).update(rawBody).digest("hex");
  const a = Buffer.from(providedHex.toLowerCase(), "hex");
  const b = Buffer.from(expectedHex, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return { valid: false, reason: "Signature mismatch." };
  }

  return { valid: true };
}

export class DeliveryDeduplicator {
  private readonly maxEntries: number;
  private readonly seen = new Set<string>();
  private readonly order: string[] = [];

  constructor(maxEntries = 2048) {
    this.maxEntries = maxEntries;
  }

  checkAndRecord(deliveryId: string | undefined): boolean {
    if (!deliveryId || deliveryId.length > 128) {
      return false;
    }
    if (this.seen.has(deliveryId)) {
      return false;
    }
    this.seen.add(deliveryId);
    this.order.push(deliveryId);
    while (this.order.length > this.maxEntries) {
      const oldest = this.order.shift();
      if (oldest) this.seen.delete(oldest);
    }
    return true;
  }
}
