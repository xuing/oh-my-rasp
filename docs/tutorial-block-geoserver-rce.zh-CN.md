# 不构建，拦截一次 GeoServer RCE

**语言：** [English](tutorial-block-geoserver-rce.md) | 简体中文

这篇教程把已发布的 agent JAR 挂到一个运行在 Java 17 上的 GeoServer 容器上，它存在 CVE-2024-36401 漏洞。你发送一条无需认证的 WFS 利用请求，然后看到拦截响应和容器日志里的 JSON 事件。你需要 Docker、`curl` 和一个 POSIX shell。

1. 从最新 Release 下载 agent JAR。

```bash
curl -fsSLO https://github.com/xuing/oh-my-rasp/releases/latest/download/ohmyrasp-agent-all.jar
```

当前目录下出现 `ohmyrasp-agent-all.jar`。

2. 用 [Vulhub](https://github.com/vulhub/vulhub) 镜像启动 GeoServer，并挂上 agent。

```bash
docker run -d --name ohmyrasp-geoserver -p 8080:8080 \
	-v "$PWD/ohmyrasp-agent-all.jar:/opt/ohmyrasp/ohmyrasp-agent-all.jar:ro" \
	-e JAVA_OPTS="-javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar -Dohmyrasp.standalone=true" \
	vulhub/geoserver:2.23.2
```

Docker 打印容器 ID。通用 JAR 识别到 Java 17，并自动启动 Java 17 构建。`-Dohmyrasp.standalone=true` 选择[独立模式](agent.zh-CN.md#操作模式)，这个模式会拦截，并把事件写到 `stderr`。

3. 等 GeoServer 就绪。

```bash
until curl -sf -o /dev/null "http://localhost:8080/geoserver/web/"; do sleep 2; done
```

命令不打印任何内容。GeoServer 就绪后它返回，大约需要 20 秒。

4. 发送 CVE-2024-36401 利用请求。`valueReference` 参数让 GeoTools 执行 `Runtime.getRuntime().exec(...)`。

```bash
curl -sS -w "\nHTTP %{http_code}\n" \
	"http://localhost:8080/geoserver/wfs?service=WFS&version=2.0.0&request=GetPropertyValue&typeNames=sf:archsites&valueReference=exec(java.lang.Runtime.getRuntime(),'cat%20/etc/passwd')" \
	| grep -E 'Java17RaspBlockException|HTTP '
```

`curl` 打印 `HTTP 500`，错误页里出现 `io.ohmyrasp.agent.java17.Java17RaspBlockException`。不挂 agent 时，GeoServer 会真的执行命令，然后返回针对 `java.lang.ProcessImpl` 的 `ClassCastException`。

5. 在容器日志里读拦截事件。

```bash
docker logs ohmyrasp-geoserver 2>&1 | grep ohmyrasp-detection
```

你会看到一行和下面类似的 JSON。

```json
{"event":"ohmyrasp-detection","timestamp":1796471430367,"hook":"HttpServlet.service","algorithm":"java17_request_expression_parameter","action":"block","confidence":90,"message":"Request parameter carries a runtime expression payload","details":{"parameter":"uri=/geoserver/wfs parameter=valueReference engine=xpath expressionLength=54"}}
```

6. 删除容器。

```bash
docker rm -f ohmyrasp-geoserver
```

Docker 打印 `ohmyrasp-geoserver`。

想自动对比不挂 agent 和挂了 agent 两个容器的行为，运行 [`java-agent/acceptance/vulhub/geoserver/java17.sh`](../java-agent/acceptance/vulhub/geoserver/java17.sh)。
