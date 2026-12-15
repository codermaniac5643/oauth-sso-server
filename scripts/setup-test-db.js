/**
 * Creates the test database (if missing) and applies all Prisma migrations to it.
 * Safe to run repeatedly:   npm run test:db:setup
 *
 * The test database name must contain "test", so this can never be pointed at real data.
 */
import "dotenv/config";
import { spawnSync } from "node:child_process";
import pg from "pg";

const testUrl = process.env.TEST_DATABASE_URL;

if (!testUrl) {
    console.error("TEST_DATABASE_URL is not set in .env");
    process.exit(1);
}

const url = new URL(testUrl);
const dbName = url.pathname.replace(/^\//, "");

if (!/^[a-z0-9_]*test[a-z0-9_]*$/i.test(dbName)) {
    console.error(`Refusing: "${dbName}" does not look like a test database name.`);
    process.exit(1);
}

if (testUrl === process.env.DATABASE_URL) {
    console.error("TEST_DATABASE_URL must differ from DATABASE_URL.");
    process.exit(1);
}

// Connect to the maintenance database to create the test one.
const admin = new URL(testUrl);
admin.pathname = "/postgres";
const client = new pg.Client({ connectionString: admin.toString() });

await client.connect();
const exists = await client.query("SELECT 1 FROM pg_database WHERE datname = $1", [dbName]);

if (exists.rowCount === 0) {
    await client.query(`CREATE DATABASE "${dbName}"`); // name validated above
    console.log(`Created database ${dbName}`);
} else {
    console.log(`Database ${dbName} already exists`);
}

await client.end();

const result = spawnSync("npx", ["prisma", "migrate", "deploy"], {
    stdio: "inherit",
    env: { ...process.env, DATABASE_URL: testUrl },
});

process.exit(result.status ?? 1);
