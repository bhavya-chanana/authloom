import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { AuthloomError } from "../errors.js";

export interface SecretBox {
  /** `aad` binds the ciphertext to a context (e.g. the record it belongs to); decrypt must pass the same value. */
  encrypt(plain: string, aad?: string): string;
  decrypt(token: string, aad?: string): string;
}

export type SecretBoxPurpose = "totp" | "oauth-tokens";

const PURPOSES: Record<SecretBoxPurpose, { info: string; needs: string }> = {
  totp: { info: "authloom:totp:v1", needs: "MFA" },
  "oauth-tokens": { info: "authloom:oauth-tokens:v1", needs: "storing OAuth tokens" },
};

/**
 * AES-256-GCM box keyed by HKDF-SHA256(secret, info = purpose label), so boxes for different purposes
 * can't decrypt each other's output. Token format: `v1.<iv>.<ciphertext>.<tag>` (base64url).
 */
export function createSecretBox(secret: string | undefined, purpose: SecretBoxPurpose = "totp"): SecretBox {
  const { info, needs } = PURPOSES[purpose];
  if (typeof secret !== "string" || secret.length < 32) {
    throw new AuthloomError("CONFIG_ERROR", `\`secret\` (at least 32 characters) is required for ${needs}`);
  }
  const key = Buffer.from(hkdfSync("sha256", secret, Buffer.alloc(0), info, 32));
  const fail = () => new AuthloomError("CONFIG_ERROR", "cannot decrypt");
  return {
    encrypt(plain, aad) {
      const iv = randomBytes(12);
      const c = createCipheriv("aes-256-gcm", key, iv);
      if (aad !== undefined) c.setAAD(Buffer.from(aad, "utf8"));
      const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
      return ["v1", iv.toString("base64url"), ct.toString("base64url"), c.getAuthTag().toString("base64url")].join(".");
    },
    decrypt(token, aad) {
      try {
        const [v, iv, ct, tag, extra] = token.split(".");
        if (v !== "v1" || !iv || ct === undefined || !tag || extra !== undefined) throw fail();
        const d = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64url"));
        d.setAuthTag(Buffer.from(tag, "base64url"));
        if (aad !== undefined) d.setAAD(Buffer.from(aad, "utf8"));
        return Buffer.concat([d.update(Buffer.from(ct, "base64url")), d.final()]).toString("utf8");
      } catch {
        throw fail();
      }
    },
  };
}
