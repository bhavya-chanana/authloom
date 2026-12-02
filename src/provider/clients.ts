import { AuthloomError } from "../errors.js";
import type { AuthloomInternals } from "../core/context.js";
import type { ClientAuthMethod, GrantType, OAuthClient } from "../types.js";
import type { ClientAdmin, CreateClientInput, PublicOAuthClient } from "./types.js";
import { assertValidRedirectUri, OIDC_SCOPES } from "./util.js";

const GRANTS: readonly GrantType[] = ["authorization_code", "refresh_token", "client_credentials"];
const AUTH_METHODS: readonly ClientAuthMethod[] = ["client_secret_basic", "client_secret_post", "none"];

export const toPublicClient = (c: OAuthClient): PublicOAuthClient => {
  const { secretHash: _secretHash, ...rest } = c;
  return rest;
};

export function supportedScopes(extra: string[] | undefined): string[] {
  return [...OIDC_SCOPES, ...(extra ?? [])];
}

export function createClientAdmin(internals: AuthloomInternals, tenantId: string, extraScopes: string[] | undefined): ClientAdmin {
  const { adapter, crypto } = internals;
  const supported = new Set(supportedScopes(extraScopes));

  const unique = <T>(xs: T[]): T[] => [...new Set(xs)];

  function validate(input: Required<Omit<CreateClientInput, "metadata" | "firstParty">>) {
    const name = input.name;
    if (typeof name !== "string" || !name.trim() || name.length > 200) throw new AuthloomError("INVALID_REQUEST", "Client name is required (max 200 chars)");
    if (!Array.isArray(input.grantTypes) || input.grantTypes.length === 0 || input.grantTypes.some((g) => !GRANTS.includes(g))) {
      throw new AuthloomError("INVALID_REQUEST", `grantTypes must be a non-empty subset of ${GRANTS.join(", ")}`);
    }
    if (!AUTH_METHODS.includes(input.tokenEndpointAuthMethod)) throw new AuthloomError("INVALID_REQUEST", "Invalid tokenEndpointAuthMethod");
    if (input.tokenEndpointAuthMethod === "none" && input.grantTypes.includes("client_credentials")) {
      throw new AuthloomError("INVALID_REQUEST", "Public clients cannot use the client_credentials grant");
    }
    if (!Array.isArray(input.redirectUris) || !Array.isArray(input.postLogoutRedirectUris)) throw new AuthloomError("INVALID_REQUEST", "redirectUris must be an array");
    if (input.grantTypes.includes("authorization_code") && input.redirectUris.length === 0) {
      throw new AuthloomError("INVALID_REQUEST", "At least one redirect URI is required for the authorization_code grant");
    }
    input.redirectUris.forEach((u) => assertValidRedirectUri(u));
    input.postLogoutRedirectUris.forEach((u) => assertValidRedirectUri(u, "post-logout redirect URI"));
    if (!Array.isArray(input.scopes) || input.scopes.some((s) => typeof s !== "string" || !s || /\s/.test(s))) {
      throw new AuthloomError("INVALID_SCOPE", "Invalid scopes");
    }
    const bad = input.scopes.filter((s) => !supported.has(s));
    if (bad.length) throw new AuthloomError("INVALID_SCOPE", `Unsupported scopes: ${bad.join(" ")}`);
  }

  async function load(clientId: string): Promise<OAuthClient | null> {
    if (typeof clientId !== "string" || !clientId) return null;
    const c = await adapter.getClient(clientId);
    return c && c.tenantId === tenantId ? c : null;
  }
  async function require_(clientId: string): Promise<OAuthClient> {
    const c = await load(clientId);
    if (!c) throw new AuthloomError("INVALID_CLIENT", "Client not found");
    return c;
  }
  const newSecret = () => crypto.randomToken(32);

  return {
    async create(input) {
      await internals.ensureTenant(tenantId);
      const method = input.tokenEndpointAuthMethod ?? "client_secret_basic";
      const normalized = {
        name: input.name,
        redirectUris: unique(input.redirectUris ?? []),
        postLogoutRedirectUris: unique(input.postLogoutRedirectUris ?? []),
        grantTypes: unique(input.grantTypes ?? (["authorization_code", "refresh_token"] as GrantType[])),
        scopes: unique(input.scopes ?? ["openid", "profile", "email"]),
        tokenEndpointAuthMethod: method,
      };
      validate(normalized);
      const secret = method === "none" ? null : newSecret();
      const t = internals.now();
      const client = await adapter.createClient({
        id: crypto.randomToken(18),
        tenantId,
        ...normalized,
        metadata: input.metadata ?? {},
        secretHash: secret ? crypto.sha256Hex(secret) : null,
        firstParty: input.firstParty ?? false,
        createdAt: t,
        updatedAt: t,
      });
      return { client: toPublicClient(client), clientSecret: secret };
    },
    async get(clientId) {
      const c = await load(clientId);
      return c ? toPublicClient(c) : null;
    },
    async list() {
      await internals.ensureTenant(tenantId);
      return (await adapter.listClients(tenantId)).map(toPublicClient);
    },
    async update(clientId, patch) {
      const c = await require_(clientId);
      if (patch.tokenEndpointAuthMethod !== undefined && (patch.tokenEndpointAuthMethod === "none") !== (c.tokenEndpointAuthMethod === "none")) {
        throw new AuthloomError("INVALID_REQUEST", "Cannot change between public and confidential; create a new client");
      }
      const next = {
        name: patch.name ?? c.name,
        redirectUris: unique(patch.redirectUris ?? c.redirectUris),
        postLogoutRedirectUris: unique(patch.postLogoutRedirectUris ?? c.postLogoutRedirectUris),
        grantTypes: unique(patch.grantTypes ?? c.grantTypes),
        scopes: unique(patch.scopes ?? c.scopes),
        tokenEndpointAuthMethod: patch.tokenEndpointAuthMethod ?? c.tokenEndpointAuthMethod,
      };
      validate(next);
      const updated = await adapter.updateClient(clientId, {
        ...next,
        metadata: patch.metadata ?? c.metadata,
        firstParty: patch.firstParty ?? c.firstParty,
        updatedAt: internals.now(),
      });
      if (!updated) throw new AuthloomError("INVALID_CLIENT", "Client not found");
      return toPublicClient(updated);
    },
    async rotateSecret(clientId) {
      const c = await require_(clientId);
      if (c.tokenEndpointAuthMethod === "none") throw new AuthloomError("INVALID_REQUEST", "Public clients have no secret");
      const secret = newSecret();
      await adapter.updateClient(clientId, { secretHash: crypto.sha256Hex(secret), updatedAt: internals.now() });
      return { clientSecret: secret };
    },
    async delete(clientId) {
      if (await load(clientId)) await adapter.deleteClient(clientId);
    },
  };
}
