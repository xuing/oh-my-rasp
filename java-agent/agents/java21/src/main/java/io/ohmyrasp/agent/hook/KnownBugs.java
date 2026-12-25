package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.jmx.JmxAttributeDisplay;
import io.ohmyrasp.agent.model.Detection;
import java.util.Map;

/** Bugs of the platform that do their harm without any operation that could be judged. */
final class KnownBugs {
  private KnownBugs() {}

  /**
   * On processors with AVX-512 the decoder of the JDK reads before the beginning of its input when at most three characters,
   * padding among them, are left after the last block of 64 (CVE-2026-114938).
   */
  static void beforeBase64Decode(byte[] source, int from, int to, boolean isUrl, boolean isMime) {
    // This is on the way of every decoder, so the cheap questions come first.
    if (isMime || source == null || from < 0 || to > source.length || to - from < 65) return;
    int rest = (to - from) & 63;
    if (rest < 1 || rest > 3) return;
    int padding = 0;
    while (padding < 3 && source[to - 1 - padding] == '=') padding++;
    if (padding < 1 || padding > 2 || padding > rest) return;
    for (int i = from; i < to - padding; i++) if (!isInAlphabet(source[i], isUrl)) return;
    if (HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    try {
      HookEmission.emit(Detection.log("base64", "base64_avx512_tail_underflow", 99,
          "Base64.Decoder.decode0 rejected x64 AVX-512 tail-underflow candidate (CVE-2026-114938)", OhMyRaspHooks.currentRequest(),
          Map.of("length", String.valueOf(to - from), "padding", String.valueOf(padding), "remainder", String.valueOf(rest),
              "alphabet", isUrl ? "URL-safe" : "standard", "cve", "CVE-2026-114938")), started);
    } catch (OhMyRaspBlockException refused) {
      throw refused;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeBase64Decode", failure);
    }
  }

  /** What the page that shows the attributes of a bean prints in place of {@code value}, which may be an object of the program. */
  static Object displayed(Object value) {
    return JmxAttributeDisplay.receiver(value, HookEmission.runtimeRepairEnabled());
  }

  private static boolean isInAlphabet(byte c, boolean isUrl) {
    return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || (isUrl ? c == '-' || c == '_' : c == '+' || c == '/');
  }
}
