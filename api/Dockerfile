FROM golang:1.27.5 AS build
WORKDIR /src
COPY api/go.mod api/go.sum ./
RUN go mod download
COPY api .
RUN CGO_ENABLED=0 go build -o /out/ohmyrasp-api ./cmd/ohmyrasp-api \
	&& CGO_ENABLED=0 go build -o /out/ohmyrasp-migrate ./cmd/ohmyrasp-migrate

FROM node:26.15.1-alpine AS console
WORKDIR /src
COPY console/package.json console/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY console .
RUN npm run build

FROM gcr.io/distroless/static-debian13:nonroot
ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/ohmyrasp/oh-my-rasp
LABEL org.opencontainers.image.title="OhMyRASP Control Plane" \
	org.opencontainers.image.description="Self-hosted OhMyRASP control plane: API, web console and migration binary" \
	org.opencontainers.image.version="${VERSION}" \
	org.opencontainers.image.revision="${REVISION}" \
	org.opencontainers.image.source="${SOURCE}"
COPY --from=build /out/ohmyrasp-api /ohmyrasp-api
COPY --from=build /out/ohmyrasp-migrate /ohmyrasp-migrate
# Readable by the user it runs as, whatever the umask of the checkout it was built from.
COPY --from=console --chmod=a+rX /src/dist /console
ENV OHMYRASP_CONSOLE_DIR=/console
EXPOSE 8080
ENTRYPOINT ["/ohmyrasp-api"]
