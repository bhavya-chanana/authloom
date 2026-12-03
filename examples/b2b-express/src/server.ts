import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { createServices } from "./services.js";

const config = loadConfig();
const app = createApp(config, await createServices(config));

const server = app.listen(config.port, () => {
  console.log(`[b2b-express] Acme Projects listening on port ${config.port} (${config.appUrl}), serving ${Object.keys(config.orgs).join(", ")}`);
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
