import { startBotServerFromEnv } from "./server.ts";

startBotServerFromEnv().catch((err) => {
  console.error(`Feature Racer bot failed to start: ${(err as Error).message}`);
  process.exitCode = 1;
});
