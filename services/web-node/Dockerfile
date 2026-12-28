FROM node:22.24.0-alpine3.25 AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY server.js .
COPY public ./public

# Only Node and application dependencies ship; npm, yarn and build tools stay in build.
FROM alpine:3.25.1
RUN apk upgrade --no-cache && apk add --no-cache libatomic libstdc++ ca-certificates
WORKDIR /app
COPY --from=build /usr/local/bin/node /usr/local/bin/node
COPY --from=build /app /app
RUN node --version && node --check server.js && node -e 'require("express")'
EXPOSE 3000
USER 65532:65532
CMD ["node", "server.js"]
