package cn.dev33.satoken.stp;

/** Stands for the class of Sa-Token that looks up whose token a request brings. */
public final class StpLogic {
  private final Object user;
  private final boolean isSwitch;

  /** @param isSwitch whether the program works in the name of {@code user}, whoever asked for it */
  public StpLogic(Object user, boolean isSwitch) {
    this.user = user;
    this.isSwitch = isSwitch;
  }

  public boolean isSwitch() {
    return isSwitch;
  }

  public Object getLoginId() {
    if (user == null) throw new SecurityException("not logged in");
    return user;
  }

  public Object getLoginIdDefaultNull() {
    return user;
  }
}
