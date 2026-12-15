import session from "express-session";
import connectPgSimple from "connect-pg-simple"
import { Pool } from "pg";

const sessionPool = new Pool({
    connectionString: process.env.DATABASE_URL,
});

/**
 * LEARN: sessions live in their OWN Postgres schema ("sessions"), not in "public".
 * Prisma manages only "public". When the session table sat next to Prisma's
 * tables, `prisma migrate dev` saw an unknown table, called it "drift" and offered
 * to reset the whole database. Separate schemas = separate owners = no conflict.
 *
 * LEARN: we create the schema/table ourselves at startup, under an advisory lock,
 * instead of letting connect-pg-simple do it lazily. Two processes that start at
 * the same moment (several servers, or parallel test files) would otherwise race
 * on CREATE TABLE and one would crash with "duplicate key ... pg_type".
 * An advisory lock is a named lock held by one database connection at a time.
 */
const SESSION_SCHEMA_LOCK_KEY = 727_274_001;

async function ensureSessionTable(pool) {
    const client = await pool.connect();

    try {
        await client.query("SELECT pg_advisory_lock($1)", [SESSION_SCHEMA_LOCK_KEY]);
        await client.query("CREATE SCHEMA IF NOT EXISTS sessions");
        await client.query(`
            CREATE TABLE IF NOT EXISTS sessions.session (
                sid    varchar NOT NULL COLLATE "default" PRIMARY KEY,
                sess   json NOT NULL,
                expire timestamp(6) NOT NULL
            )`);
        await client.query(
            'CREATE INDEX IF NOT EXISTS "IDX_session_expire" ON sessions.session (expire)'
        );
    } finally {
        await client.query("SELECT pg_advisory_unlock($1)", [SESSION_SCHEMA_LOCK_KEY]).catch(() => {});
        client.release();
    }
}

await ensureSessionTable(sessionPool);

const PgSessionStore = connectPgSimple(session);

if (!process.env.SESSION_SECRET) {
    throw new Error("SESSION_SECRET is required");
}

const sessionMiddleware = session({
    store: new PgSessionStore({
        pool: sessionPool,
        schemaName: "sessions",
        createTableIfMissing: false, // done above, under a lock
    }),
    name: "oauth.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: 1000 * 60 * 60,
    },
});

export default sessionMiddleware;