import java.io.Serializable;
import java.util.Collections;
import java.util.List;

/** What the application works with. */
public class Order implements Serializable {
    private static final long serialVersionUID = 1L;
    private String name = "rice";
    private int price = 12;

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public int getPrice() {
        return price;
    }

    public void setPrice(int price) {
        this.price = price;
    }

    public List<Order> getLines() {
        return Collections.singletonList(this);
    }

    @Override public String toString() {
        return "order of " + name + " for " + price;
    }
}
