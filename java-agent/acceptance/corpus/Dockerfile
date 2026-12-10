ARG BASE
FROM ${BASE}
USER root
ARG UID_NUMBER
ARG GID_NUMBER
RUN sed -i "/^[^:]*:[^:]*:${UID_NUMBER}:/d; /^corpus:/d" /etc/passwd \
    && echo "corpus:x:${UID_NUMBER}:${GID_NUMBER}:corpus:/work/home:/bin/bash" >> /etc/passwd \
    && (getent group "${GID_NUMBER}" >/dev/null || echo "corpus:x:${GID_NUMBER}:" >> /etc/group) \
    && for f in "$JAVA_HOME"/bin/*; do if [ -f "$f" ] && [ -x "$f" ]; then ln -sf "$f" "/usr/local/bin/${f##*/}"; fi; done
USER ${UID_NUMBER}:${GID_NUMBER}
