FROM node:20-alpine
WORKDIR /app
COPY . .
RUN ls -la /app && find /app -type f -not -path "*/node_modules/*" | head -50
CMD ["sh","-c","npm install --omit=dev; E=$(find /app -type f -name server.js | head -1); echo ENTRY=$E; exec node \"$E\""]
