FROM node:22-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY public ./public
COPY src ./src
RUN mkdir -p /app/uploads

ARG BUILD_COMMIT
ENV NODE_ENV=production BUILD_COMMIT=${BUILD_COMMIT}
EXPOSE 3000

CMD ["npm", "start"]
