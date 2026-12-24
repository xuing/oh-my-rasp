# Block Java2Shell without a build

**Languages:** English | [简体中文](tutorial-block-java2shell.zh-CN.md)

This tutorial attaches the released agent JAR to a small program that decodes Base64 on Java 25. The program decodes one valid input and one Java2Shell exploit input. You watch both runs, first without the agent and then with it. You need Docker, `curl`, and a POSIX shell. You do not need a Java toolchain on your machine.

Java2Shell is the common name of CVE-2026-114938, a memory-corruption flaw in the JDK Base64 decoder. On x86-64 machines with AVX-512, a crafted input makes the vectorized decoder write past the end of the output array. An application is exposed when it decodes input that an attacker controls.

1. Download the agent JAR from the latest release.

```bash
curl -fsSLO https://github.com/xuing/oh-my-rasp/releases/latest/download/ohmyrasp-agent-all.jar
```

The file `ohmyrasp-agent-all.jar` is now in the current directory.

2. Write the demo program.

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

The file `DecodeDemo.java` is now in the current directory. The first input is valid Base64 of 64 characters. The second input is the exploit shape. It has 66 characters and one trailing `=` pad. In a real attack these bytes come from input that the attacker controls, such as a request body or a queue message.

3. Run the program without the agent.

```bash
docker run --rm -v "$PWD:/work" -w /work amazoncorretto:25 java DecodeDemo.java
```

The program prints one result and one exception.

```
benign input decoded: 48 bytes
Exception in thread "main" java.lang.IllegalArgumentException: Last unit does not have enough valid bits
	at java.base/java.util.Base64$Decoder.decode0(Base64.java:872)
```

The valid input decodes to 48 bytes. The exploit input is not valid Base64, so the JDK throws. On an unpatched JVM this decode can write past the end of the output array, and nothing prints that write. You cannot tell from this output whether the write happened. Silent corruption is what makes this flaw dangerous.

4. Run the program with the agent attached.

```bash
docker run --rm -v "$PWD:/work" -w /work amazoncorretto:25 java -javaagent:ohmyrasp-agent-all.jar -Dohmyrasp.standalone=true DecodeDemo.java
```

`-Dohmyrasp.standalone=true` selects [standalone mode](agent.md#operating-modes), which blocks by default and writes events to `stderr`. The valid input decodes as before. The exploit input now produces one JSON event and one exception.

```
benign input decoded: 48 bytes
[OHMYRASP] {"timestamp":"2026-12-05T14:04:08.862427084Z","kind":"detection","hook":"base64","algorithm":"base64_avx512_tail_underflow","action":"block","confidence":99,"latency_us":1073,"message":"Base64.Decoder.decode0 rejected x64 AVX-512 tail-underflow candidate (CVE-2026-114938)","request":{"method":"","uri":"","query":"","parameters":{},"headers":{}},"details":{"alphabet":"standard","cve":"CVE-2026-114938","length":"66","remainder":"2","padding":"1"}}
Exception in thread "main" io.ohmyrasp.agent.hook.OhMyRaspBlockException: Base64.Decoder.decode0 rejected x64 AVX-512 tail-underflow candidate (CVE-2026-114938)
	at io.ohmyrasp.agent.hook.HookEmission.emitInternal(HookEmission.java:340)
	...
	at java.base/java.util.Base64$Decoder.decode0(Base64.java)
```

The exception is thrown inside `java.util.Base64$Decoder.decode0`, before the input reaches the native decoder. The stack trace shows the position of the guard. The JVM also prints a warning about class-data sharing because the agent appends to the bootstrap class path. The warning is harmless.

The guard sits inside the JDK method that the exploit must pass through, and it does not depend on how the input arrives. This demo has no HTTP request at all, and the guard still holds. Input that reaches the decoder through a queue, a file, or a binary protocol passes no perimeter filter. The check reads only the length, the padding, and the alphabet of the input. The detector never records the input bytes. [The detector reference](detection.md#base64-avx-512-tail-underflow-guard-cve-2026-114938) describes the exact input shape, and [`java-agent/rules/cases/base64_avx512_tail_underflow.toml`](../java-agent/rules/cases/base64_avx512_tail_underflow.toml) holds the rule cases, which the probes run on JDK 8, 11, 17, 21, and 25. To attach the agent to a real application, continue with [Getting started](getting-started.md).
