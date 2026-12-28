import com.sun.tools.attach.AgentLoadException;
import com.sun.tools.attach.VirtualMachine;

/** Has a running JVM load an agent, as shirudo does. Arguments: the process, the JAR, the options. */
public final class Attach {
  private Attach() {}

  public static void main(String[] args) throws Exception {
    VirtualMachine machine = VirtualMachine.attach(args[0]);
    try {
      machine.loadAgent(args[1], args[2]);
    } catch (AgentLoadException refused) {
      System.out.println(refused.getMessage());
      System.exit(1);
    } finally {
      machine.detach();
    }
  }
}
