import type { Mfa } from "../config.js";
import { KeywardError } from "../errors.js";
import type { KeywardInternals } from "./context.js";

/** STUB: replaced by the MFA implementation. */
export function createMfa(_internals: KeywardInternals, _tenantId: string): Mfa {
  const nope = async (): Promise<never> => {
    throw new KeywardError("CONFIG_ERROR", "MFA not implemented yet");
  };
  return {
    enrollTotp: nope,
    confirmTotp: nope,
    removeFactor: nope,
    listFactors: nope,
    regenerateRecoveryCodes: nope,
    verifySignIn: nope,
    verifyCode: nope,
  };
}
