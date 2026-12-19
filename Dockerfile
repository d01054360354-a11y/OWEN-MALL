FROM node:20-alpine
WORKDIR /app
COPY . .
RUN npm install --omit=dev || true
CMD ["sh","-c","F=$(ls /app/*.js /app/*/*.js 2>/dev/null | grep -Ei 'serv?er\\.js' | head -1); [ -z \"$F\" ] && F=$(ls /app/*.js /app/*/*.js 2>/dev/null | head -1); echo RUNNING:$F; exec node \"$F\""]
