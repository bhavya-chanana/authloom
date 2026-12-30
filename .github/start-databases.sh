#!/usr/bin/env bash
# Starts Postgres and MongoDB for the tests. A step, not `services:`, because a service has one image source, and GitHub's shared
# runners often hit the download limit of ECR Public ("Data limit exceeded"). Here the next source is tried instead.
set -euo pipefail

SOURCES=(public.ecr.aws/docker/library mirror.gcr.io/library docker.io/library)

# Prints the full name of the image, pulled from the first source that serves it.
pull() {
  local source
  for source in "${SOURCES[@]}"; do
    if timeout 120 docker pull --quiet "$source/$1" >&2; then
      echo "$source/$1"
      return
    fi
    echo "::warning::$source did not serve $1" >&2
  done
  echo "::error::No source served $1" >&2
  return 1
}

postgres=$(pull postgres:16)
mongo=$(pull mongo:7)

health=(--health-interval 2s --health-timeout 5s --health-retries 30)
docker run -d --name postgres -p 5432:5432 \
  -e POSTGRES_USER=authloom -e POSTGRES_PASSWORD=authloom -e POSTGRES_DB=authloom_test \
  "${health[@]}" --health-cmd "pg_isready -h 127.0.0.1 -U authloom -d authloom_test" "$postgres"
docker run -d --name mongo -p 27017:27017 \
  "${health[@]}" --health-cmd "mongosh --quiet --eval 'db.runCommand({ ping: 1 }).ok'" "$mongo"

for name in postgres mongo; do
  for _ in {1..60}; do
    status=$(docker inspect -f '{{.State.Health.Status}}' "$name")
    [ "$status" = healthy ] && continue 2
    sleep 1
  done
  echo "::error::$name is $status after 60 seconds"
  docker logs "$name"
  exit 1
done
