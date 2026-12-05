# Block GeoServer RCE without a build

**Languages:** English | [简体中文](tutorial-block-geoserver-rce.zh-CN.md)

This tutorial attaches the released agent JAR to a GeoServer container that runs on Java 17 and is vulnerable to CVE-2024-36401. You send an unauthenticated WFS exploit request. Then you read the block response and the JSON event in the container log. You need Docker, `curl`, and a POSIX shell.

1. Download the agent JAR from the latest release.

```bash
curl -fsSLO https://github.com/xuing/oh-my-rasp/releases/latest/download/ohmyrasp-agent-all.jar
```

The file `ohmyrasp-agent-all.jar` is now in the current directory.

2. Start GeoServer from the [Vulhub](https://github.com/vulhub/vulhub) image with the agent attached.

```bash
docker run -d --name ohmyrasp-geoserver -p 8080:8080 \
	-v "$PWD/ohmyrasp-agent-all.jar:/opt/ohmyrasp/ohmyrasp-agent-all.jar:ro" \
	-e JAVA_OPTS="-javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar -Dohmyrasp.standalone=true" \
	vulhub/geoserver:2.23.2
```

Docker prints the container ID. The universal JAR detects Java 17 and starts the Java 17 build. `-Dohmyrasp.standalone=true` selects [standalone mode](agent.md#operating-modes), which blocks and writes events to `stderr`.

3. Wait until GeoServer answers.

```bash
until curl -sf -o /dev/null "http://localhost:8080/geoserver/web/"; do sleep 2; done
```

The command prints nothing. It returns when GeoServer is ready, after about 20 seconds.

4. Send the CVE-2024-36401 exploit request. The `valueReference` parameter asks GeoTools to evaluate `Runtime.getRuntime().exec(...)`.

```bash
curl -sS -w "\nHTTP %{http_code}\n" \
	"http://localhost:8080/geoserver/wfs?service=WFS&version=2.0.0&request=GetPropertyValue&typeNames=sf:archsites&valueReference=exec(java.lang.Runtime.getRuntime(),'cat%20/etc/passwd')" \
	| grep -E 'Java17RaspBlockException|HTTP '
```

`curl` prints `HTTP 500` and an error line that names `io.ohmyrasp.agent.java17.Java17RaspBlockException`. Without the agent, GeoServer executes the command and returns a `ClassCastException` on `java.lang.ProcessImpl`.

5. Read the block event in the container log.

```bash
docker logs ohmyrasp-geoserver 2>&1 | grep ohmyrasp-detection
```

You see one JSON line like this line.

```json
{"event":"ohmyrasp-detection","timestamp":1796471430367,"hook":"HttpServlet.service","algorithm":"java17_request_expression_parameter","action":"block","confidence":90,"message":"Request parameter carries a runtime expression payload","details":{"parameter":"uri=/geoserver/wfs parameter=valueReference engine=xpath expressionLength=54"}}
```

6. Remove the container.

```bash
docker rm -f ohmyrasp-geoserver
```

Docker prints `ohmyrasp-geoserver`.

To compare a container with no agent against a protected container automatically, run [`java-agent/acceptance/vulhub/geoserver/java17.sh`](../java-agent/acceptance/vulhub/geoserver/java17.sh).
