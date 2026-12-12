import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.decision.DecisionCore;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.request.RequestCredentialRules;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Collections;

/** Replay policy inputs and ordinary request fixtures against the supplied agent. */
public class OfflinePolicy {
    public static void main(String[] args) throws Exception {
        boolean smoke = "smoke".equals(args[1]);
        Class<?> implementation = smoke ? RequestCredentialRules.class : DecisionCore.class;
        if (!Paths.get(implementation.getProtectionDomain().getCodeSource().getLocation().toURI())
                .toRealPath().equals(Paths.get(args[0]).toRealPath())) {
            throw new IllegalArgumentException("Unexpected decision implementation");
        }
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        boolean[] values = {false, true};
        boolean[] engines = values;
        if ("native-policy".equals(args[1])) {
            if (args.length != 3 || !("primary".equals(args[2]) || "backport".equals(args[2]))) {
                throw new IllegalArgumentException("Expected an agent family");
            }
            engines = new boolean[]{ "primary".equals(args[2]) };
            System.out.println(String.join("\t", "runtime", System.getProperty("java.specification.version"),
                System.getProperty("java.runtime.version")));
        }
        for (String line; (line = input.readLine()) != null;) {
            String[] fields = line.split("\\t", -1);
            if (smoke) {
                String uri = new String(Base64.getDecoder().decode(fields[0]), StandardCharsets.UTF_8);
                // Public, synthetic credential pair used by the Spring Boot smoke-test client.
                String header = fields[1].equals("basic") ? "Basic " + Base64.getEncoder()
                    .encodeToString("admin:admin".getBytes(StandardCharsets.UTF_8)) : "";
                RequestCredentialRules.DefaultCredential result =
                    RequestCredentialRules.defaultCredential(uri, Collections.emptyMap(), header);
                System.out.println(result == null ? "-" : result.credentialId);
                continue;
            }
            String rule = fields[0];
            String basis = fields[1].isEmpty() ? null : fields[1];
            DecisionCore.Finding finding = DecisionCore.Finding.uncontrolled(rule, basis);
            for (boolean primary : engines) {
                for (boolean request : values) {
                    for (boolean outside : values) {
                        ControlSnapshot control = ControlSnapshot.startup(StartupSettings.Mode.BLOCK, true, outside);
                        DecisionCore.RequestEvidence evidence = primary
                            ? DecisionCore.RequestEvidence.forPrimary(request, false, false, false)
                            : DecisionCore.RequestEvidence.forBackport(request, false, false);
                        int scenario = (primary ? 4 : 0) + (request ? 2 : 0) + (outside ? 1 : 0);
                        System.out.println(String.join("\t", rule, fields[1], Integer.toString(scenario),
                            Boolean.toString(RuleIds.isKnown(rule)), RuleIds.canonical(rule),
                            DecisionCore.decide(finding, control, evidence).outcome.name()));
                    }
                }
            }
        }
    }
}
