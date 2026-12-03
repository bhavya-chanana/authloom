/**
 * Registers a public OIDC client the tests use to get access tokens with chosen scopes. Run by servers.ts
 * (through the auth server's tsx) against the same database as the server. Prints { clientId } as JSON.
 */
import { loadConfig } from "../../auth-server/src/config.js";
import { createServices } from "../../auth-server/src/services.js";

const { provider } = await createServices(loadConfig());
const { client } = await provider.clients.create({
  name: "E2E probe",
  redirectUris: ["http://localhost/e2e-probe/callback"],
  scopes: ["openid", "profile", "email", "orders:read"],
  tokenEndpointAuthMethod: "none", // public client: PKCE instead of a secret
});
console.log(JSON.stringify({ clientId: client.id }));
