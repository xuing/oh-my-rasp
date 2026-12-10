package org.jaxen;

/** Minimal stand-in for the Jaxen class Ant loads in an isolated loader. */
public class BaseXPath {
  public BaseXPath(String expression) {
    if (expression == null || expression.length() == 0) throw new IllegalArgumentException("expression");
  }
}
