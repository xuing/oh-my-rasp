package javax.servlet;

/**
 * Minimal stand-in for the servlet request wrapper, for the receiver-connection tests: the agent reads it
 * reflectively, so the tests need no servlet API on their classpath, only this class's exact name.
 */
public class ServletRequestWrapper {
  private final Object request;

  public ServletRequestWrapper(Object request) {
    this.request = request;
  }

  public Object getRequest() {
    return request;
  }
}
