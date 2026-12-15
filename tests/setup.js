/**
 * Loaded before every test file (`node --import ./tests/setup.js`).
 *
 * LEARN: tests must never touch real data. They create and delete users, clients
 * and tokens, so they get their OWN database. This file points DATABASE_URL at
 * TEST_DATABASE_URL BEFORE the app loads (dotenv never overrides variables that
 * are already set), and refuses to run if that would hit the dev database.
 */
import "dotenv/config";

const testUrl = process.env.TEST_DATABASE_URL;
const devUrl = process.env.DATABASE_URL;

if (!testUrl) {
    throw new Error(
        "TEST_DATABASE_URL is not set. Tests need their own database: see 'Testing' in README/PLAN."
    );
}

const dbName = (url) => new URL(url).pathname.replace(/^\//, "");

if (!dbName(testUrl).includes("test")) {
    throw new Error(`Refusing to run tests: database "${dbName(testUrl)}" does not look like a test database.`);
}

if (devUrl && testUrl === devUrl) {
    throw new Error("TEST_DATABASE_URL must differ from DATABASE_URL.");
}

process.env.DATABASE_URL = testUrl;
process.env.NODE_ENV = "test";
