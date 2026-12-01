#!/usr/bin/env bash
# Start the original, never-patched Juice Shop on 127.0.0.1:3000 (design doc Section 8.2).
# Published on 127.0.0.1 only.
set -euo pipefail

IMAGE="bkimminich/juice-shop:v20.4.0"
NAME="juice-shop"

if docker container inspect "$NAME" > /dev/null 2>&1; then
    docker start "$NAME" > /dev/null
else
    docker run -d --name "$NAME" --restart unless-stopped -p 127.0.0.1:3000:3000 "$IMAGE" > /dev/null
fi

for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null http://127.0.0.1:3000/rest/admin/application-version; then
        echo "original Juice Shop is up on http://127.0.0.1:3000"
        exit 0
    fi
    sleep 2
done
echo "Error: http://127.0.0.1:3000 did not answer within 120 s" >&2
exit 1
