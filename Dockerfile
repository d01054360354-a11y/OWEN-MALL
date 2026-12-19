FROM node:20-alpine
WORKDIR /app
COPY . .
RUN find /app -maxdepth 3 -name server.js -print
CMD ["sh","-c","DIR=$(dirname $(find /app -name server.js | head -1)) && cd $DIR && npm install --omit=dev && node server.js"]
