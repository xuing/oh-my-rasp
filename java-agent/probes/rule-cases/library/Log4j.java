import org.apache.logging.log4j.core.lookup.Interpolator;
import org.apache.logging.log4j.core.lookup.StrSubstitutor;

/** Replaces the variables in a message, as the pattern of a log does. A log would hide the agent's exception. */
public final class Log4j implements Library {
  @Override public String run(String text) {
    return "wrote " + new StrSubstitutor(new Interpolator()).replace(text);
  }
}
