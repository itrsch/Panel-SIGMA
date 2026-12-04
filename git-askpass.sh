#!/bin/sh
case "$1" in
  *Username*) echo "x-access-token" ;;
  *Password*) cat /app/data/github_token 2>/dev/null || echo "$GITHUB_TOKEN" ;;
esac
