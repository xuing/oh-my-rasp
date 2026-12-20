package io.ohmyrasp.agent.policy;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Reads cloud policies as the Java agent does and prints what it takes from their config.
 * stdin: one "<id><TAB><policy json>" per line. arg 0: a file of URI probes, one per line.
 * stdout: one JSON object per line.
 */
public final class GoldenReadings {
  public static void main(String[] args) throws Exception {
    List<String> probes = Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8);
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
    for (String line; (line = in.readLine()) != null; ) {
      int tab = line.indexOf('\t');
      String id = line.substring(0, tab);
      String policy = line.substring(tab + 1);
      StringBuilder out = new StringBuilder("{\"id\":").append(quote(id)).append(",\"java\":");
      try {
        AgentPolicy.PolicyConfig config = AgentPolicy.parse(policy).config();
        out.append("{\"allowlist_enabled\":").append(config.allowlistEnabled());
        out.append(",\"allowlist_entries\":[");
        for (int i = 0; i < config.allowlistEntries().size(); i++) {
          out.append(i == 0 ? "" : ",").append(quote(config.allowlistEntries().get(i)));
        }
        out.append("],\"enforces\":").append("enforce".equalsIgnoreCase(config.hardeningMode()));
        out.append(",\"block_reflection_abuse\":").append(config.blockReflectionAbuse());
        out.append(",\"block_process_execution\":").append(config.blockProcessExecution());
        out.append(",\"permits_outside_request_block\":").append(config.permitsOutsideRequestBlock());
        out.append(",\"allowlisted\":{");
        for (int i = 0; i < probes.size(); i++) {
          RequestContext request = new RequestContext("GET", probes.get(i), "", Map.of(), Map.of());
          Detection detection = Detection.log("request", "probe", 50, "probe", request, Map.of());
          out.append(i == 0 ? "" : ",").append(quote(probes.get(i))).append(':').append(config.allowlisted(detection));
        }
        out.append("}}");
      } catch (RuntimeException | StackOverflowError e) {
        out.append("{\"rejected\":").append(quote(e.getClass().getSimpleName() + ": " + e.getMessage())).append('}');
      }
      System.out.println(out.append('}'));
    }
  }

  private static String quote(String text) {
    StringBuilder sb = new StringBuilder("\"");
    for (char c : text.toCharArray()) {
      switch (c) {
        case '"' -> sb.append("\\\"");
        case '\\' -> sb.append("\\\\");
        default -> {
          if (c < 0x20 || c > 0x7e) {
            sb.append(String.format("\\u%04x", (int) c));
          } else {
            sb.append(c);
          }
        }
      }
    }
    return sb.append('"').toString();
  }
}
