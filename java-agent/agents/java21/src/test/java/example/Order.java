package example;

import java.io.Serializable;

/** Something that a program keeps, for tests of formats that make objects. */
public final class Order implements Serializable {
  private static final long serialVersionUID = 1;
  private String name;

  public String getName() {
    return name;
  }

  public void setName(String name) {
    this.name = name;
  }
}
