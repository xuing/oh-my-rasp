package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.util.WeakOwners;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Secrets that everybody can read in the source of a product. A program signs its tokens with one of them until somebody
 * sets another, and so can anybody else. Whatever library it uses, the platform makes the signature, both when the program
 * gives out a token and when it checks one. A token that it checks and did not give out was made by somebody else.
 */
public final class Signatures {
  /**
   * @param product whose tokens it signs, as events name it
   * @param isShared whether several servers with the same secret usually take each other's tokens
   */
  public record Secret(String product, boolean isShared) {}

  private static final Map<String, Secret> PUBLISHED = new HashMap<>();

  static {
    publish("FXQXbJtbCLxODc6tGci732pkH1cyf8Qg", new Secret("hugegraph-default-token-secret", false)); // CVE-2024-43441
    publish("86295dd0c4ef69a1036b0b0c15158d77", new Secret("dubbo-admin-default-sign-secret", false));
    publish("SecretKey012345678901234567890123456789012345678901234567890123456789", new Secret("nacos-default-token-secret", true));
  }

  /** @param request the one that brought a token which somebody else signed with the {@code secret} */
  public record Forged(Secret secret, RequestContext request) {}

  /** The tokens that this program gave out last, by their signatures. */
  private static final Set<String> GIVEN_OUT = Collections.synchronizedSet(Collections.newSetFromMap(new LinkedHashMap<>() {
    @Override
    protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
      return size() > 1 << 12;
    }
  }));

  /** What signs with a published secret now. */
  private static final WeakOwners<Secret> SIGNING = new WeakOwners<>();

  private Signatures() {}

  /** Some programs take the secret as it stands, and others for the Base64 form of one. */
  private static void publish(String secret, Secret about) {
    PUBLISHED.put(secret, about);
    // A last character that stands alone does not make a byte, and the platform refuses it.
    String whole = secret.length() % 4 == 1 ? secret.substring(0, secret.length() - 1) : secret;
    PUBLISHED.put(new String(Base64.getMimeDecoder().decode(whole), StandardCharsets.ISO_8859_1), about);
  }

  static boolean isPublished(String secret) {
    return PUBLISHED.containsKey(secret);
  }

  /** {@code signer} is going to sign with {@code key}. */
  public static void begin(Object signer, Key key) {
    byte[] secret = key == null ? null : key.getEncoded();
    Secret published = secret == null ? null : PUBLISHED.get(new String(secret, StandardCharsets.ISO_8859_1));
    if (published != null) SIGNING.put(signer, published);
    else SIGNING.remove(signer);
  }

  /** The signer has made {@code signature}. When a request brought the same one, the program checks a token. Null if that is its own. */
  public static Forged forged(Object signer, byte[] signature) {
    Secret published = SIGNING.get(signer);
    if (published == null) return null;
    String end = '.' + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
    if (GIVEN_OUT.contains(end)) return null;
    RequestContext request = Operations.bringing(end);
    if (request != null) return new Forged(published, request);
    GIVEN_OUT.add(end);
    return null;
  }
}
