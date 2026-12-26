import org.apache.commons.jxpath.JXPathContext;

public final class JxPath implements Library {
  @Override public String run(String text) {
    return "got " + JXPathContext.newContext(new Person()).getValue(text);
  }
}
