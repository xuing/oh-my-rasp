package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.file.ArchiveEntryContext;
import java.io.File;
import java.lang.StackWalker.StackFrame;
import java.lang.reflect.Array;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import java.util.function.Function;

/**
 * Shared reflection, stack inspection, value extraction, and archive-entry bookkeeping used by
 * the package-private hook delegates behind {@link OhMyRaspHooks}.
 */
public final class HookSupport {
  public static final ArchiveEntryContext ARCHIVE_ENTRY = new ArchiveEntryContext();

  private static final StackWalker STACK_WALKER =
      StackWalker.getInstance(
          Set.of(StackWalker.Option.RETAIN_CLASS_REFERENCE, StackWalker.Option.SHOW_REFLECT_FRAMES));

  // The bounds of the XMLDecoder argument traversal, the backports' numbers: nesting below the
  // arguments array, and elements taken from any array or Iterable (a null, a skipped value or a
  // nested container counts as one), so an endless Iterable of empty values ends too.
  private static final int JAVA_BEANS_ARGUMENT_DEPTH = 3;
  private static final int JAVA_BEANS_ARGUMENT_ITEMS = 64;

  private static final Function<Stream<StackFrame>, Boolean> XML_STACK = HookSupport::containsXmlParser;
  private static final Function<Stream<StackFrame>, List<String>> STACK_NAMES = HookSupport::classNames;

  private HookSupport() {}

  static List<String> toStringList(Object value) {
    if (value == null) {
      return List.of();
    }
    if (value instanceof String string) {
      return List.of(string);
    }
    if (value instanceof Iterable<?> iterable) {
      var items = new ArrayList<String>();
      for (Object item : iterable) {
        items.add(String.valueOf(item));
      }
      return items;
    }
    if (value.getClass().isArray()) {
      int length = Array.getLength(value);
      var items = new ArrayList<String>(length);
      for (int i = 0; i < length; i++) {
        items.add(String.valueOf(Array.get(value, i)));
      }
      return items;
    }
    return List.of(String.valueOf(value));
  }

  public static List<String> springConfigLocations(Object value) {
    var sources = new ArrayList<String>();
    for (String item : toStringList(value)) {
      if (item == null || item.isBlank()) {
        continue;
      }
      String trimmed = item.trim();
      for (String part : trimmed.split("\\s+")) {
        if (!part.isBlank()) {
          sources.add(part);
        }
      }
    }
    return sources;
  }

  public static Optional<String> invokeString(Object target, String methodName) {
    return target == null ? Optional.empty() : invokeString(target.getClass(), target, methodName);
  }

  public static Optional<String> invokeString(Class<?> api, Object target, String methodName) {
    try {
      Method method = accessibleMethod(api, methodName);
      Object value = method == null ? null : method.invoke(target);
      return value == null ? Optional.empty() : Optional.of(String.valueOf(value));
    } catch (ReflectiveOperationException | RuntimeException e) {
      return Optional.empty();
    }
  }

  static Optional<Object> invoke(Object target, String methodName) {
    try {
      if (target == null) {
        return Optional.empty();
      }
      Method method = accessibleMethod(target.getClass(), methodName);
      return method == null ? Optional.empty() : Optional.ofNullable(method.invoke(target));
    } catch (ReflectiveOperationException | RuntimeException e) {
      return Optional.empty();
    }
  }

  static String javaBeansTargetType(Object target) {
    if (target instanceof Class<?> clazz) {
      return clazz.getName();
    }
    return target == null ? "" : target.getClass().getName();
  }

  static List<String> javaBeansArguments(Object target, Object arguments) {
    var items = new ArrayList<String>();
    int[] budget = {JAVA_BEANS_ARGUMENT_ITEMS};
    addJavaBeansArgument(items, arguments, 0, budget);
    if (target instanceof ProcessBuilder processBuilder) {
      // command() is the list the application gave the builder, so it is bounded as an argument is.
      for (String item : processBuilder.command()) {
        if (budget[0]-- <= 0) break;
        if (item != null) items.add(item);
      }
    }
    return items;
  }

  private static void addJavaBeansArgument(List<String> items, Object value, int depth, int[] budget) {
    if (value == null || depth > JAVA_BEANS_ARGUMENT_DEPTH || budget[0] <= 0) {
      return;
    }
    if (value instanceof Iterable<?> iterable) {
      for (Object item : iterable) {
        if (budget[0]-- <= 0) return;
        addJavaBeansArgument(items, item, depth + 1, budget);
      }
      return;
    }
    if (value.getClass().isArray()) {
      int length = Array.getLength(value);
      for (int i = 0; i < length; i++) {
        if (budget[0]-- <= 0) return;
        addJavaBeansArgument(items, Array.get(value, i), depth + 1, budget);
      }
      return;
    }
    items.add(String.valueOf(value));
  }

  static String expressionText(Object expression) {
    if (expression == null) {
      return "";
    }
    if (expression instanceof CharSequence text) {
      return text.toString();
    }
    Optional<String> expressionString = invokeString(expression, "getExpressionString");
    if (expressionString.isPresent()) {
      return expressionString.orElseThrow();
    }
    Optional<String> ast = invokeString(expression, "toStringAST");
    if (ast.isPresent()) {
      return ast.orElseThrow();
    }
    return String.valueOf(expression);
  }

  public static List<String> javaSourceTexts(Object units) {
    if (units == null) {
      return List.of();
    }
    if (units instanceof Iterable<?> iterable) {
      var sources = new ArrayList<String>();
      for (Object unit : iterable) {
        String source = javaSourceText(unit);
        if (!source.isBlank()) {
          sources.add(source);
        }
      }
      return sources;
    }
    String source = javaSourceText(units);
    return source.isBlank() ? List.of() : List.of(source);
  }

  public static String javaSourceText(Object unit) {
    if (unit == null) {
      return "";
    }
    if (unit instanceof CharSequence text) {
      return text.toString();
    }
    try {
      Method getCharContent = accessibleMethod(unit.getClass(), "getCharContent", boolean.class);
      Object content = getCharContent == null ? null : getCharContent.invoke(unit, true);
      if (content != null) {
        return String.valueOf(content);
      }
    } catch (ReflectiveOperationException | RuntimeException e) {
      // Fall through to a conservative string representation.
    }
    return String.valueOf(unit);
  }

  /**
   * The public method {@code name} as declared by a public type this class can call into:
   * {@code type} itself when it qualifies, else the nearest superclass or interface that does.
   */
  static Method accessibleMethod(Class<?> type, String name, Class<?>... parameters) {
    var pending = new ArrayList<Class<?>>();
    pending.add(type);
    for (int i = 0; i < pending.size(); i++) {
      Class<?> candidate = pending.get(i);
      if (callable(candidate)) {
        try {
          Method method = candidate.getMethod(name, parameters);
          if (callable(method.getDeclaringClass())) {
            return method;
          }
        } catch (NoSuchMethodException e) {
          // A type that does not declare it: try what it extends.
        }
      }
      if (candidate.getSuperclass() != null && !pending.contains(candidate.getSuperclass())) {
        pending.add(candidate.getSuperclass());
      }
      for (Class<?> implemented : candidate.getInterfaces()) {
        if (!pending.contains(implemented)) {
          pending.add(implemented);
        }
      }
    }
    return null;
  }

  private static boolean callable(Class<?> type) {
    return Modifier.isPublic(type.getModifiers()) && type.getModule().isExported(type.getPackageName());
  }

  static String pathFrom(Object value) {
    if (value == null) {
      return "";
    }
    if (value instanceof File file) {
      return file.getPath();
    }
    return String.valueOf(value);
  }

  static String contentFrom(Object value) {
    if (value == null) {
      return "";
    }
    if (value instanceof CharSequence text) {
      return text.toString();
    }
    if (value instanceof byte[] bytes) {
      int length = Math.min(bytes.length, 8192);
      return new String(bytes, 0, length, StandardCharsets.UTF_8);
    }
    if (value instanceof char[] chars) {
      return new String(chars, 0, Math.min(chars.length, 8192));
    }
    if (value instanceof Iterable<?> iterable) {
      StringBuilder builder = new StringBuilder();
      for (Object item : iterable) {
        if (builder.length() > 8192) {
          break;
        }
        if (builder.length() > 0) {
          builder.append('\n');
        }
        builder.append(String.valueOf(item));
      }
      return builder.toString();
    }
    if (value.getClass().isArray()) {
      StringBuilder builder = new StringBuilder();
      int length = Math.min(Array.getLength(value), 256);
      for (int i = 0; i < length && builder.length() <= 8192; i++) {
        if (builder.length() > 0) {
          builder.append('\n');
        }
        builder.append(String.valueOf(Array.get(value, i)));
      }
      return builder.toString();
    }
    return String.valueOf(value);
  }

  static boolean isXmlParserStack() {
    try {
      return STACK_WALKER.walk(XML_STACK);
    } catch (Throwable ignored) {
      return false;
    }
  }

  static List<String> stackTraceClassNames() {
    try {
      return STACK_WALKER.walk(STACK_NAMES);
    } catch (Throwable ignored) {
      return Collections.emptyList();
    }
  }

  private static boolean containsXmlParser(Stream<StackFrame> frames) {
    var it = frames.iterator();
    while (it.hasNext()) {
      String name = it.next().getClassName();
      if (name.startsWith("com.sun.org.apache.xerces") || name.contains(".xerces.")) return true;
    }
    return false;
  }

  private static List<String> classNames(Stream<StackFrame> frames) {
    var names = new ArrayList<String>();
    var it = frames.iterator();
    while (names.size() < 48 && it.hasNext()) names.add(it.next().getClassName());
    return List.copyOf(names);
  }

  static boolean stackLooksCxfAegisAttachment(List<String> classNames) {
    for (String className : classNames) {
      if ("org.apache.cxf.aegis.type.mtom.AttachmentUtil".equals(className)
          || "org.apache.cxf.attachment.AttachmentUtil".equals(className)) {
        return true;
      }
    }
    return false;
  }
}
