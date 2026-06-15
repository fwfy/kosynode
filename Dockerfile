FROM node:20 AS build-env
WORKDIR /app
COPY . .
WORKDIR /app
RUN npm ci

FROM oven/bun:distroless
COPY --from=build-env /app /app
WORKDIR /app

VOLUME ["/app/kosynode_db.json"]
USER 1000
EXPOSE 7222/tcp

CMD [ "/app/kosynode.ts" ]
