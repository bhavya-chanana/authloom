import type { Passkeys } from "../config.js";
import { KeywardError } from "../errors.js";
import type { KeywardInternals } from "./context.js";

/** STUB: replaced by the passkey implementation. */
export function createPasskeys(_internals: KeywardInternals, _tenantId: string): Passkeys {
  const nope = async (): Promise<never> => {
    throw new KeywardError("CONFIG_ERROR", "Passkeys not implemented yet");
  };
  return {
    startRegistration: nope,
    finishRegistration: nope,
    startAuthentication: nope,
    finishAuthentication: nope,
    list: nope,
    rename: nope,
    remove: nope,
  };
}
