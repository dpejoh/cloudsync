FROM node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df

WORKDIR /app
COPY --chown=node:node LICENSE /app/
COPY --chown=node:node deploy/server-package.json /app/package.json
COPY --chown=node:node src/protocol /app/src/protocol
COPY --chown=node:node src/server /app/src/server

USER node
ENV CLOUDSYNC_HOST=0.0.0.0
EXPOSE 8080
ENTRYPOINT ["node", "src/server/node/main.ts"]
CMD ["serve", "/data"]
