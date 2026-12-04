FROM node:22-alpine

WORKDIR /app
RUN apk add --no-cache docker-cli docker-cli-compose git ca-certificates tzdata && \
    git config --global --add safe.directory '*'

COPY server.mjs ./server.mjs
COPY git-askpass.sh ./git-askpass.sh
COPY public ./public
RUN chmod +x ./git-askpass.sh && mkdir -p /app/data

ENV TZ=Asia/Jakarta
EXPOSE 5001

CMD ["node", "server.mjs"]
