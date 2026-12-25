# A Tomcat with one of the compatibility playgrounds and the agent JAR. TOMCAT_IMAGE picks the Tomcat and JDK
# versions, PLAYGROUND_PROJECT the project under playgrounds/ built for them. The compose files here set both.
ARG TOMCAT_IMAGE=tomcat:8.5-jdk8-temurin
ARG PLAYGROUND_PROJECT=java8

FROM gradle:9.9.4-jdk25 AS build
ARG PLAYGROUND_PROJECT
WORKDIR /workspace
COPY --chown=gradle:gradle . .
RUN gradle --no-daemon :agents:all:agentAllJar ":playgrounds:${PLAYGROUND_PROJECT}:war"

FROM ${TOMCAT_IMAGE}
ARG PLAYGROUND_PROJECT
RUN rm -rf /usr/local/tomcat/webapps/*
COPY --from=build /workspace/playgrounds/${PLAYGROUND_PROJECT}/build/libs/playground-${PLAYGROUND_PROJECT}.war /usr/local/tomcat/webapps/ROOT.war
COPY --from=build /workspace/agents/all/build/libs/ohmyrasp-agent-all.jar /opt/ohmyrasp/ohmyrasp-agent-all.jar
RUN mkdir -p /opt/ohmyrasp/logs && chmod -R 777 /opt/ohmyrasp
ENV OHMYRASP_LOG=/opt/ohmyrasp/logs/events.jsonl
ENV OHMYRASP_LOG_SYNC=true
ENV UMASK=0000
