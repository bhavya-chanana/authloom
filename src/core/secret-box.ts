import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import type { KeyManagementProvider } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { ExistingData } from "./crypto.js";

export interface SecretBox {
  /** `aad` binds the ciphertext to a context (e.g. the record it belongs to); decrypt must pass the same value. */
  encrypt(plain: string, aad?: string): Promise<string>;
  decrypt(token: string, aad?: string): Promise<string>;
  /**
   * True when `token` was not produced with the current key (or the current KMS key id), i.e. it should be
   * re-encrypted the next time it is written. Plaintext and malformed values also report true.
   */
  needsReencrypt(token: string): boolean;
}

export type SecretBoxPurpose = "totp" | "oauth-tokens" | "sso-client";

const PURPOSES: Record<SecretBoxPurpose, { info: string; needs: string }> = {
  totp: { info: "authloom:totp:v1", needs: "MFA" },
  "oauth-tokens": { info: "authloom:oauth-tokens:v1", needs: "storing OAuth tokens" },
  "sso-client": { info: "authloom:sso-client:v1", needs: "storing SSO client secrets" },
};

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const b64s = (s: string) => Buffer.from(s, "utf8").toString("base64url");
const fromB64 = (s: string) => Buffer.from(s, "base64url");
const fromB64s = (s: string) => Buffer.from(s, "base64url").toString("utf8");
const fail = () => new AuthloomError("CONFIG_ERROR", "cannot decrypt");
/** Fixed HKDF salt for keys derived from `config.secret` (v3 values, localKms "2." wraps). 0.8.0 used an empty salt. */
const KDF_SALT = Buffer.from("authloom:kdf-salt:v1", "utf8");
const EMPTY_SALT = Buffer.alloc(0);

interface KeyEntry {
  key: Buffer;
  ref: string;
}

function seal(key: Buffer, plain: string, aad: Buffer | undefined) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  if (aad) c.setAAD(aad);
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return { iv: b64(iv), ct: b64(ct), tag: b64(c.getAuthTag()) };
}

function open(key: Buffer, iv: string, ct: string, tag: string, aad: Buffer | undefined): string {
  const d = createDecipheriv("aes-256-gcm", key, fromB64(iv), { authTagLength: 16 }); // refuses a shortened tag
  d.setAuthTag(fromB64(tag));
  if (aad) d.setAAD(aad);
  return Buffer.concat([d.update(fromB64(ct)), d.final()]).toString("utf8");
}

/**
 * AES-256-GCM box.
 *
 * Without `kms`: keyed by HKDF-SHA256(secret, fixed salt, info = purpose label), so boxes for different purposes
 * can't decrypt each other's output. `secret` may be `[current, ...previous]`; new values use the first one. Format
 * `v3.<keyRef>.<iv>.<ciphertext>.<tag>` where keyRef identifies the secret (a keyed hash of the derived key,
 * never the key itself). Values written by 0.8.0 and earlier (`v2.<keyRef>...` and `v1.<iv>...`, keyed by
 * HKDF with an empty salt) still decrypt with any configured secret and report needsReencrypt.
 *
 * With `cnsa2`: the same with HKDF-SHA384 and HMAC-SHA384, format `v4.<keyRef>...`. v1 to v3 values decrypt only with
 * "migrate". v4 values decrypt with the mode off too, so it can be turned off again.
 *
 * With `kms`: envelope encryption. A fresh 256-bit data key per value encrypts it (AES-256-GCM), the KMS wraps
 * the data key. Format `e1.<keyId>.<wrapped>.<iv>.<ciphertext>.<tag>`, every field base64url so dots in
 * ids can't break parsing. v1/v2/v3 values still decrypt when `secret` is also configured.
 *
 * All formats bind `aad` (and for `e1` also the purpose). Failures throw a generic "cannot decrypt".
 */
export function createSecretBox(
  secret: string | string[] | undefined,
  purpose: SecretBoxPurpose = "totp",
  kms?: KeyManagementProvider,
  cnsa2: ExistingData | null = null,
): SecretBox {
  const { info, needs } = PURPOSES[purpose];
  const list = secret === undefined ? [] : Array.isArray(secret) ? secret : [secret];
  if (list.length === 0 && !kms) {
    throw new AuthloomError("CONFIG_ERROR", `\`secret\` (at least 32 characters) or \`kms\` is required for ${needs}`);
  }
  for (const s of list) {
    if (typeof s !== "string" || s.length < 32) {
      throw new AuthloomError("CONFIG_ERROR", `\`secret\` (at least 32 characters, every entry) is required for ${needs}`);
    }
  }
  if (kms && (typeof kms.keyId !== "string" || !kms.keyId || typeof kms.wrapKey !== "function" || typeof kms.unwrapKey !== "function")) {
    throw new AuthloomError("CONFIG_ERROR", "`kms` needs a keyId, wrapKey and unwrapKey");
  }

  const derive = (hash: "sha256" | "sha384", salt: Buffer): KeyEntry[] =>
    [...new Set(list)].map((s) => {
      const key = Buffer.from(hkdfSync(hash, s, salt, info, 32));
      return { key, ref: createHmac(hash, key).update("authloom:keyid").digest().subarray(0, 8).toString("base64url") };
    });
  const readSha256 = cnsa2 !== "refuse";
  const keysByVersion: Record<string, KeyEntry[]> = {
    v4: derive("sha384", KDF_SALT),
    v3: readSha256 ? derive("sha256", KDF_SALT) : [],
    v2: readSha256 ? derive("sha256", EMPTY_SALT) : [],
  };
  const version = cnsa2 ? "v4" : "v3";
  const current = keysByVersion[version]![0];
  const kmsAad = (aad: string | undefined) => Buffer.from(JSON.stringify([purpose, aad ?? null]), "utf8");
  const plainAad = (aad: string | undefined) => (aad === undefined ? undefined : Buffer.from(aad, "utf8"));

  async function encryptKms(k: KeyManagementProvider, plain: string, aad: string | undefined): Promise<string> {
    const dataKey = randomBytes(32);
    try {
      const wrapped = await k.wrapKey(new Uint8Array(dataKey));
      if (typeof wrapped !== "string" || !wrapped) throw new AuthloomError("CONFIG_ERROR", "kms.wrapKey must return a non-empty string");
      const { iv, ct, tag } = seal(dataKey, plain, kmsAad(aad));
      return ["e1", b64s(k.keyId), b64s(wrapped), iv, ct, tag].join(".");
    } finally {
      dataKey.fill(0);
    }
  }

  const needsRewrap = (e1: string[]): boolean => !!e1[1] && !!e1[2] && kms?.needsRewrap?.(fromB64s(e1[2]), fromB64s(e1[1])) === true;

  return {
    async encrypt(plain, aad) {
      if (kms) return encryptKms(kms, plain, aad);
      const { iv, ct, tag } = seal(current!.key, plain, plainAad(aad));
      return [version, current!.ref, iv, ct, tag].join(".");
    },

    async decrypt(token, aad) {
      try {
        const parts = typeof token === "string" ? token.split(".") : [];
        if (parts[0] === "e1") {
          const [, kid, wrapped, iv, ct, tag, extra] = parts;
          if (!kms || !kid || !wrapped || !iv || ct === undefined || !tag || extra !== undefined) throw fail();
          const raw = await kms.unwrapKey(fromB64s(wrapped), fromB64s(kid));
          if (!(raw instanceof Uint8Array) || raw.length !== 32) throw fail();
          const dataKey = Buffer.from(raw);
          try {
            return open(dataKey, iv, ct, tag, kmsAad(aad));
          } finally {
            dataKey.fill(0);
          }
        }
        if (parts[0] === "v4" || parts[0] === "v3" || parts[0] === "v2") {
          const [v, ref, iv, ct, tag, extra] = parts;
          const entry = keysByVersion[v]!.find((k) => k.ref === ref);
          if (!entry || !iv || ct === undefined || !tag || extra !== undefined) throw fail();
          return open(entry.key, iv, ct, tag, plainAad(aad));
        }
        if (parts[0] === "v1") {
          const [, iv, ct, tag, extra] = parts;
          if (!iv || ct === undefined || !tag || extra !== undefined) throw fail();
          for (const k of keysByVersion.v2!) {
            try {
              return open(k.key, iv, ct, tag, plainAad(aad));
            } catch {
              // try the next configured secret
            }
          }
        }
        throw fail();
      } catch {
        throw fail();
      }
    },

    needsReencrypt(token) {
      if (typeof token !== "string") return true;
      const parts = token.split(".");
      if (kms) {
        if (parts[0] !== "e1" || parts.length !== 6) return true;
        return parts[1] !== b64s(kms.keyId) || needsRewrap(parts);
      }
      return !(parts[0] === version && parts.length === 5 && parts[1] === current!.ref);
    },
  };
}

/**
 * Reference `KeyManagementProvider`: wraps data keys with AES-256-GCM under an HKDF-derived key from `secret`.
 * It shows the interface and is fine when your secret already lives in a secrets manager; it adds no
 * protection beyond `secret` itself. For a real KMS, implement the same interface over AWS KMS, GCP KMS or
 * Vault Transit. The key id is bound as AAD, so a wrapped key only unwraps under the id it was wrapped with.
 * Wraps are `2.<iv>.<ct>.<tag>` (salted HKDF); 0.8.0 wraps `<iv>.<ct>.<tag>` (unsalted) still unwrap.
 *
 * `cnsa2` (needed when `createAuthloom` has `cnsa2`): HKDF-SHA384 and wraps `3.<iv>.<ct>.<tag>`. "migrate" still unwraps the
 * older ones, "refuse" does not. `3.` wraps unwrap without the option too, so the mode can be turned off again.
 */
export function localKms(secret: string, keyId = "local", opts: { cnsa2?: ExistingData } = {}): KeyManagementProvider {
  if (typeof secret !== "string" || secret.length < 32) {
    throw new AuthloomError("CONFIG_ERROR", "localKms requires a secret of at least 32 characters");
  }
  if (typeof keyId !== "string" || !keyId) throw new AuthloomError("CONFIG_ERROR", "localKms keyId must be a non-empty string");
  const { cnsa2 } = opts;
  if (cnsa2 !== undefined && cnsa2 !== "migrate" && cnsa2 !== "refuse") throw new AuthloomError("CONFIG_ERROR", 'localKms cnsa2 must be "migrate" or "refuse"');
  const derive = (hash: string, salt: Buffer) => Buffer.from(hkdfSync(hash, secret, salt, "authloom:local-kms:v1", 32));
  const readSha256 = cnsa2 !== "refuse";
  /** By wrap version; "" is a 0.8.0 wrap, which has none. */
  const keys = new Map([["3", derive("sha384", KDF_SALT)], ...(readSha256 ? ([["2", derive("sha256", KDF_SALT)], ["", derive("sha256", EMPTY_SALT)]] as const) : [])]);
  const version = cnsa2 ? "3" : "2";
  const aadFor = (id: string) => Buffer.from(`authloom:local-kms:${id}`, "utf8");
  const versionOf = (parts: string[]) => (parts.length === 4 ? parts[0]! : "");
  const provider: LocalKms = {
    [LOCAL_KMS]: cnsa2 ?? null,
    keyId,
    async wrapKey(dataKey) {
      const { iv, ct, tag } = seal(keys.get(version)!, Buffer.from(dataKey).toString("base64"), aadFor(keyId));
      return [version, iv, ct, tag].join(".");
    },
    async unwrapKey(wrapped, id) {
      if (id !== keyId) throw fail();
      try {
        const parts = wrapped.split(".");
        const v = versionOf(parts);
        const k = keys.get(v);
        const [iv, ct, tag, extra] = v ? parts.slice(1) : parts;
        if (!k || !iv || !ct || !tag || extra !== undefined) throw fail();
        return new Uint8Array(Buffer.from(open(k, iv, ct, tag, aadFor(id)), "base64"));
      } catch {
        throw fail();
      }
    },
    ...(cnsa2 === "migrate" ? { needsRewrap: (wrapped: string) => versionOf(wrapped.split(".")) !== "3" } : {}),
  };
  return provider;
}

/** A property rather than a WeakMap, so that a copy ({ ...kms }) still says what it is. */
const LOCAL_KMS = Symbol.for("authloom.localKms");
type LocalKms = KeyManagementProvider & { [LOCAL_KMS]?: ExistingData | null };
/** The `cnsa2` option a localKms was made with (null: none), so `createAuthloom` can refuse one that differs from its own. Undefined for any other KMS. */
export const localKmsMode = (kms: KeyManagementProvider): ExistingData | null | undefined => (kms as LocalKms)[LOCAL_KMS];
