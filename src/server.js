import env from "./config/env.js";
import app from "./app.js";
import { startCleanupJob } from "./jobs/cleanup.js";

app.listen(env.PORT, () => {
    console.log(`OAuth server listening on http://localhost:${env.PORT}`);
});

startCleanupJob();
