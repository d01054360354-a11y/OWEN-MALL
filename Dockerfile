FROM node:20-alpine
WORKDIR /app
ADD https://raw.githubusercontent.com/o01054360354-a11y/OWEN-MALL/main/package.json ./
RUN npm install --omit=dev
ADD https://raw.githubusercontent.com/o01054360354-a11y/OWEN-MALL/main/server.js ./
ENV NODE_ENV=production
EXPOSE 10000
CMD ["node", "server.js"]
