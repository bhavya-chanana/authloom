import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { createServices } from "./services.js";

const config = loadConfig();
const app = createApp(config, await createServices(config));

const server = app.listen(config.port, () => {
  console.log(`[auth-server] ${config.company} listening on port ${config.port}`);
  console.log(`[auth-server] issuer ${config.issuer}  (discovery: ${config.issuer}/.well-known/openid-configuration)`);
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
