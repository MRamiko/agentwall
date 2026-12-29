FROM node:22-alpine
LABEL org.opencontainers.image.source="https://github.com/kim40404/agentwall"
LABEL org.opencontainers.image.license="MIT"
LABEL io.modelcontextprotocol.server.name="io.github.kim40404/agentwall"
WORKDIR /app
COPY . .
RUN npm ci && npm run build && npm prune --omit=dev
USER node
ENTRYPOINT ["node", "bin/agentwall.js", "mcp"]
