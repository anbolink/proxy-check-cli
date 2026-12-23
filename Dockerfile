FROM node:22-alpine

ARG VERSION=0.4.5

LABEL org.opencontainers.image.title="AnBo Proxy Check CLI & MCP Server" \
      org.opencontainers.image.description="Zero-dependency Node.js CLI and MCP server for proxy, residential IP, DNS leak, and AI platform unlock checks." \
      org.opencontainers.image.url="https://www.anbolink.com/tools/proxy-check-cli" \
      org.opencontainers.image.documentation="https://www.anbolink.com/tools/proxy-check-cli" \
      org.opencontainers.image.source="https://github.com/anbolink/proxy-check-cli" \
      org.opencontainers.image.vendor="AnBoLink" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

WORKDIR /app

COPY package.json LICENSE ./
COPY bin ./bin
COPY src ./src

RUN sed -i 's/\r$//' /app/bin/proxy-check.mjs \
    && chmod +x /app/bin/proxy-check.mjs \
    && ln -s /app/bin/proxy-check.mjs /usr/local/bin/proxy-check

USER node

ENTRYPOINT ["node", "/app/bin/proxy-check.mjs"]
