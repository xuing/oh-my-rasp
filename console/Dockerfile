# syntax=docker/dockerfile:1
FROM node:26.15.0-alpine AS build
WORKDIR /src
COPY package.json package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:1.31.11-alpine-slim
RUN apk upgrade --no-cache
LABEL org.opencontainers.image.title="OhMyRASP Console" \
      org.opencontainers.image.description="Application-centric RASP control console"
ENV NGINX_PORT=8080 \
    API_UPSTREAM=http://api:8080
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=build /src/dist /usr/share/nginx/html
RUN find /usr/share/nginx/html -type d -exec chmod 755 {} \; \
    && find /usr/share/nginx/html -type f -exec chmod 644 {} \;
EXPOSE 8080
