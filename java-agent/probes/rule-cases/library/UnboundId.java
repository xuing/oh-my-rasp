import com.unboundid.ldap.sdk.Filter;

/** Reads a filter as every search in a directory does first. */
public final class UnboundId implements Library {
  @Override public String run(String text) throws Exception {
    return "read " + Filter.create(text);
  }
}
