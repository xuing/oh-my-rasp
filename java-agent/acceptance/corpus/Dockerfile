ARG BASE
ARG TOOLCHAIN=base
FROM ${BASE} AS base

FROM base AS ping
USER root
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
FROM base AS python
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3 python-is-python3 && rm -rf /var/lib/apt/lists/*

FROM base AS xvfb
USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
      xvfb xauth libx11-6 libxext6 libxrender1 libxtst6 libxi6 && rm -rf /var/lib/apt/lists/*

FROM base AS chromium
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      default-jdk-headless chromium-driver ca-certificates curl git unzip && rm -rf /var/lib/apt/lists/*
ENV JAVA_HOME=/usr/lib/jvm/default-java

FROM ${TOOLCHAIN}
USER root
ARG UID_NUMBER
ARG GID_NUMBER
RUN sed -i "/^[^:]*:[^:]*:${UID_NUMBER}:/d; /^corpus:/d" /etc/passwd \
    && echo "corpus:x:${UID_NUMBER}:${GID_NUMBER}:corpus:/work/home:/bin/bash" >> /etc/passwd \
    && (getent group "${GID_NUMBER}" >/dev/null || echo "corpus:x:${GID_NUMBER}:" >> /etc/group) \
    && for f in "$JAVA_HOME"/bin/*; do if [ -f "$f" ] && [ -x "$f" ]; then ln -sf "$f" "/usr/local/bin/${f##*/}"; fi; done
USER ${UID_NUMBER}:${GID_NUMBER}
