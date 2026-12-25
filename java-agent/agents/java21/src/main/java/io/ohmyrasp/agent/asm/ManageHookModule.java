package io.ohmyrasp.agent.asm;

/** The management interface of the platform calls an operation of some bean. */
final class ManageHookModule extends HookTable {
  ManageHookModule() {
    before("com/sun/jmx/interceptor/DefaultMBeanServerInterceptor.invoke"
        + "(Ljavax/management/ObjectName;Ljava/lang/String;[Ljava/lang/Object;[Ljava/lang/String;)Ljava/lang/Object;", "beforeManage([Ljava/lang/Object;)V", 2);
  }
}
