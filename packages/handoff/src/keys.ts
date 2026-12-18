import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex } from "@featureracer/core";

export type SigningKeyPair = {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
};

export function deriveKeyId(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({ type: "spki", format: "der" });
  return `ed25519:${sha256Hex(der).slice(0, 16)}`;
}

export function derivePublicKeyPem(privateKeyPem: string): string {
  const priv = createPrivateKey(privateKeyPem);
  const pub = createPublicKey(priv);
  return pub.export({ type: "spki", format: "pem" }).toString();
}

export function generateSigningKeyPair(): SigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return {
    keyId: deriveKeyId(publicKey),
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
  };
}

export function writeKeyPairFiles(
  dir: string,
  name = "featureracer-handoff",
): SigningKeyPair & { privateKeyPath: string; publicKeyPath: string } {
  mkdirSync(dir, { recursive: true });
  const pair = generateSigningKeyPair();
  const privateKeyPath = join(dir, `${name}.private.pem`);
  const publicKeyPath = join(dir, `${name}.public.pem`);
  writeFileSync(privateKeyPath, pair.privateKeyPem, { mode: 0o600, encoding: "utf8" });
  writeFileSync(publicKeyPath, pair.publicKeyPem, { mode: 0o644, encoding: "utf8" });
  return { ...pair, privateKeyPath, publicKeyPath };
}
