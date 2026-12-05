#!/bin/sh
# Docker entrypoint: apply migrations, optionally seed dev fixtures, then
# run the command given (default: the API server).
set -e

echo "Applying database migrations..."
alembic upgrade head

exec "$@"
