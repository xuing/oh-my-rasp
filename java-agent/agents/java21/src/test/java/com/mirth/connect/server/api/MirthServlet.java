package com.mirth.connect.server.api;

/** Stands for the servlets of Mirth Connect. */
public class MirthServlet {
  private final boolean hasUser;

  public MirthServlet(boolean hasUser) {
    this.hasUser = hasUser;
  }

  public void initLogin() {
    if (!hasUser) throw new SecurityException("401");
  }
}
