import java.io.ObjectInputFilter;
import java.util.function.BinaryOperator;

/** The setups with an application filter factory, an API of Java 17. The reads are those of SerialFilterCheck. */
public final class SerialFilterFactoryCheck {
  public static void main(String[] args) throws Exception {
    BinaryOperator<ObjectInputFilter> factory = args[0].equals("startup")
        ? (previous, next) -> next
        : (current, next) -> next == null ? SerialFilterCheck.APPLICATION : next;
    // Java takes one factory per JVM, before the first ObjectInputStream: the agent must have set none and opened none.
    ObjectInputFilter.Config.setSerialFilterFactory(factory);
    if (ObjectInputFilter.Config.getSerialFilterFactory() != factory) throw new AssertionError(args[0] + " factory identity");
    SerialFilterCheck.main(args);
  }
}
