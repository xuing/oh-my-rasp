import groovy.lang.GroovyShell;

public final class Groovy implements Library {
  @Override public String run(String text) {
    return "got " + new GroovyShell().evaluate(text);
  }
}
