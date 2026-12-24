# 免构建拦截 Java2Shell

**语言：** [English](tutorial-block-java2shell.md) | 简体中文

本教程把已发布的 agent JAR 挂载到 Java 25 上一个执行 Base64 解码的小程序。程序解码一个合法输入和一个 Java2Shell 攻击输入。你先后观察两次运行，先不挂 agent，再挂上 agent。你需要 Docker、`curl` 和一个 POSIX shell。你的机器上不需要 Java 工具链。

Java2Shell 是 CVE-2026-114938 的俗名，它是 JDK Base64 解码器中的一个内存破坏漏洞。在支持 AVX-512 的 x86-64 机器上，特制输入会让向量化解码器写出输出数组的末尾。只要应用解码了攻击者控制的输入，它就暴露在风险中。

1. 从最新发布下载 agent JAR。

```bash
curl -fsSLO https://github.com/xuing/oh-my-rasp/releases/latest/download/ohmyrasp-agent-all.jar
```

当前目录下现在有 `ohmyrasp-agent-all.jar`。

2. 写演示程序。

```bash
cat > DecodeDemo.java <<'EOF'
import java.util.Base64;

public class DecodeDemo {
    public static void main(String[] args) {
        String benign = "QUJD".repeat(16);
        System.out.println("benign input decoded: " + Base64.getDecoder().decode(benign).length + " bytes");

        String attack = "A".repeat(65) + "=";
        System.out.println("attack input decoded: " + Base64.getDecoder().decode(attack).length + " bytes");
    }
}
EOF
```

当前目录下现在有 `DecodeDemo.java`。第一个输入是 64 个字符的合法 Base64。第二个输入是攻击形态。它有 66 个字符，结尾带一个 `=` 填充。真实攻击中，这些字节来自攻击者控制的输入，比如请求体或队列消息。

3. 不挂 agent 运行程序。

```bash
docker run --rm -v "$PWD:/work" -w /work amazoncorretto:25 java DecodeDemo.java
```

程序打印一个结果和一个异常。

```
benign input decoded: 48 bytes
Exception in thread "main" java.lang.IllegalArgumentException: Last unit does not have enough valid bits
	at java.base/java.util.Base64$Decoder.decode0(Base64.java:872)
```

合法输入解码出 48 字节。攻击输入不是合法 Base64，所以 JDK 抛出异常。在未修复的 JVM 上，这次解码可能写出输出数组的末尾，而没有任何输出会显示这次写入。你无法从这段输出判断写入是否发生。无声的破坏正是这个漏洞危险的地方。

4. 挂上 agent 运行程序。

```bash
docker run --rm -v "$PWD:/work" -w /work amazoncorretto:25 java -javaagent:ohmyrasp-agent-all.jar -Dohmyrasp.standalone=true DecodeDemo.java
```

`-Dohmyrasp.standalone=true` 选择[独立模式](agent.zh-CN.md#操作模式)，它默认阻断攻击并把事件写到 `stderr`。合法输入照常解码。攻击输入现在产生一条 JSON 事件和一个异常。

```
benign input decoded: 48 bytes
[OHMYRASP] {"timestamp":"2026-12-05T14:04:08.862427084Z","kind":"detection","hook":"base64","algorithm":"base64_avx512_tail_underflow","action":"block","confidence":99,"latency_us":1073,"message":"Base64.Decoder.decode0 rejected x64 AVX-512 tail-underflow candidate (CVE-2026-114938)","request":{"method":"","uri":"","query":"","parameters":{},"headers":{}},"details":{"alphabet":"standard","cve":"CVE-2026-114938","length":"66","remainder":"2","padding":"1"}}
Exception in thread "main" io.ohmyrasp.agent.hook.OhMyRaspBlockException: Base64.Decoder.decode0 rejected x64 AVX-512 tail-underflow candidate (CVE-2026-114938)
	at io.ohmyrasp.agent.hook.HookEmission.emitInternal(HookEmission.java:340)
	...
	at java.base/java.util.Base64$Decoder.decode0(Base64.java)
```

异常在 `java.util.Base64$Decoder.decode0` 内部抛出，输入根本没有到达原生解码器。调用栈展示了防护的位置。JVM 还会打印一条关于类数据共享的警告，因为 agent 追加了启动类路径。这条警告无害。

防护位于攻击必须穿过的 JDK 方法内部，它不依赖输入的到达方式。这个演示里完全没有 HTTP 请求，而防护依然成立。经由队列、文件或二进制协议到达解码器的输入不经过任何边界防火墙。检查只读取输入的长度、填充和字母表。检测器从不记录输入字节。[检测器参考](detection.zh-CN.md#base64-avx-512-尾部越界防护cve-2026-114938)描述了确切的输入形态，[`java-agent/rules/cases/base64_avx512_tail_underflow.toml`](../java-agent/rules/cases/base64_avx512_tail_underflow.toml) 保存着规则用例，探针在 JDK 8、11、17、21 和 25 上运行它们。要把 agent 挂到真实应用上，继续阅读[快速上手](getting-started.zh-CN.md)。
