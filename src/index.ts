import { createSaasServer } from "./server.js";

const { server, store, config } = createSaasServer();

server.listen(config.port, config.host, () => {
  const stats = store.getStats();
  console.log(
    JSON.stringify({
      event: "server_started",
      service: "saas-rbac-starter",
      url: `http://${config.host}:${config.port}`,
      ...stats,
    })
  );
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    store.eventBus.closeAll();
    server.close(() => {
      process.exit(0);
    });
  });
}
