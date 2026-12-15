#!/bin/sh
# Apply pending database migrations, then start the server.
# `migrate deploy` is safe to run on every start: it only applies what is missing.
set -e
npx prisma migrate deploy
exec node src/server.js
