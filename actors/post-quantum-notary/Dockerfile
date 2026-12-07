FROM apify/actor-node:24-slim
COPY --chown=myuser:myuser package*.json ./
RUN npm --quiet set progress=false \
    && npm install --omit=dev --omit=optional --audit=false --fund=false \
    && node --version && rm -r ~/.npm
COPY --chown=myuser:myuser . ./
CMD ["node", "src/main.js"]
