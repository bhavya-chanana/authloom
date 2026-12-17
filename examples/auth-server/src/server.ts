import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { createServices } from "./services.js";

const config = loadConfig();
const services = await createServices(config);
const app = createApp(config, services);

const server = app.listen(config.port, () => {
  console.log(`[auth-server] ${config.company} listening on port ${config.port}`);
  console.log(`[auth-server] issuer ${config.issuer}  (discovery: ${config.issuer}/.well-known/openid-configuration)`);
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => server.close(() => void services.close().finally(() => process.exit(0))));
}
