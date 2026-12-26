import java.util.HashMap;

public final class Ognl implements Library {
  @Override public String run(String text) throws Exception {
    return "got " + ognl.Ognl.getValue(text, new HashMap<Object, Object>(), new Person());
  }
}
