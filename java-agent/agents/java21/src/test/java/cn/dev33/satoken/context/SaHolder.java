package cn.dev33.satoken.context;

/** Stands for the class of Sa-Token that knows the request of a thread. */
public final class SaHolder {
  /** The request as the server has it. */
  public static Object source;

  private SaHolder() {}

  public static Request getRequest() {
    return new Request(source);
  }

  public record Request(Object getSource) {}
}
