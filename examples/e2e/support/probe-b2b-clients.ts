/**
 * Registers a public OIDC client in each organization (acme, globex) so the tests can get access and refresh tokens with chosen
 * scopes. Run by servers.ts (through the auth server's tsx) against the same database as the server. Prints { acme, globex } as JSON.
 */
import { loadConfig } from "../../auth-server/src/config.js";
import { createServices } from "../../auth-server/src/services.js";

const { provider } = await createServices(loadConfig());
const ids: Record<string, string> = {};
for (const org of ["acme", "globex"]) {
  const { client } = await provider.tenant(org).clients.create({
    name: "E2E probe",
    redirectUris: ["http://localhost/e2e-probe/callback"],
    scopes: ["openid", "profile", "email", "projects:read", "projects:write", "offline_access"],
    grantTypes: ["authorization_code", "refresh_token"],
    tokenEndpointAuthMethod: "none", // public client: PKCE instead of a secret
    firstParty: true,
  });
  ids[org] = client.id;
}
console.log(JSON.stringify(ids));
