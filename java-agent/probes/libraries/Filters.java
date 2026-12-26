import java.io.InvalidClassException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.util.Map;
import java.util.function.BinaryOperator;

/** Filters that the application has of its own. They came with Java 9. */
public final class Filters {
    public static void add(Map<String, OperationServer.Operation> all) throws Exception {
        if (!System.getProperty("java.specification.version").matches("9|1[0-6]")) {
            // Java takes this once, before the first stream is opened. So nobody may have opened one, or set another.
            BinaryOperator<ObjectInputFilter> later = (before, own) -> own == null ? before : own;
            ObjectInputFilter.Config.class.getMethod("setSerialFilterFactory", BinaryOperator.class).invoke(null, later);
        }
        for (boolean orders : new boolean[]{true, false}) {
            all.put("filter/" + (orders ? "everything" : "no orders"), request -> {
                try (ObjectInputStream in = new ObjectInputStream(request.getInputStream())) {
                    in.setObjectInputFilter(asked -> asked.serialClass() == Order.class && !orders
                        ? ObjectInputFilter.Status.REJECTED : ObjectInputFilter.Status.ALLOWED);
                    return in.readObject().getClass().getName();
                } catch (InvalidClassException refused) {
                    return "refused";
                }
            });
        }
    }
}
