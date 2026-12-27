package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.http.RequestBodyVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** The program reads the body of a request: the stream that a server or a filter gives it, or the reader of Tomcat. */
final class RequestBodyHookModule implements HookModule {
  @Override
  public boolean names(String className) {
    return RequestBodyVisitor.isReader(className);
  }

  @Override
  public boolean concerns(ClassShape type) {
    return RequestBodyVisitor.matches(type.name(), type.parent());
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    boolean reader = RequestBodyVisitor.isReader(method.type().name());
    return RequestBodyVisitor.wrap(reader, visitor, method.access(), method.name(), method.descriptor(), Type.getObjectType(EntryAdvice.HOOKS));
  }
}
