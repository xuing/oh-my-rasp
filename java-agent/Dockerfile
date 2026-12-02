ARG TOMCAT_IMAGE=tomcat:11.0-jdk25

FROM gradle:9.9.3-jdk25 AS build
ARG PLAYGROUND_WAR=playgrounds/jakarta/build/libs/playground-jakarta.war
WORKDIR /workspace
COPY --chown=gradle:gradle . .
RUN gradle --no-daemon clean test :agents:java21:agentJava21Jar :playgrounds:jakarta:war :playgrounds:javax:war
RUN mkdir -p /workspace/build/selected && cp "/workspace/${PLAYGROUND_WAR}" /workspace/build/selected/playground.war

FROM ${TOMCAT_IMAGE}
RUN rm -rf /usr/local/tomcat/webapps/*
COPY --from=build /workspace/build/selected/playground.war /usr/local/tomcat/webapps/ROOT.war
COPY --from=build /workspace/agents/java21/build/libs/ohmyrasp-agent-java21.jar /opt/ohmyrasp/ohmyrasp-agent-java21.jar
RUN mkdir -p /opt/ohmyrasp/logs && chmod -R 777 /opt/ohmyrasp
ENV OHMYRASP_LOG=/opt/ohmyrasp/logs/events.jsonl
ENV OHMYRASP_LOG_SYNC=true
ENV UMASK=0000
