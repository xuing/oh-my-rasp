// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.base64guard;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.security.ProtectionDomain;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A shield that prepends a guard to java.util.Base64$Decoder.decode0, which
 * rejects the x64 AVX-512 tail-underflow input shape before the vulnerable
 * stub writes out of bounds. Uses only the public Class-File API (no
 * third-party deps).
 *
 * decode0 is java.base code, which sees only the bootstrap loader: it calls
 * GuardCheck.check through a ShirudoHooks slot, which holds a no-op once the
 * shield is uninstalled. The uninstall then has the agent restore decode0.
 */
public final class Base64Guard implements Shield {
    private static final String TARGET = "java/util/Base64$Decoder";
    private static final ClassDesc DECODER = ClassDesc.of("java.util.Base64$Decoder");
    private static final ClassDesc HOOKS = ClassDesc.of("com.shirudo.agent.hooks.v1.ShirudoHooks");
    private static final ClassDesc MH = ClassDesc.of("java.lang.invoke.MethodHandle");
    private static final MethodType CHECK = MethodType.methodType(void.class, byte[].class,
            int.class, int.class, boolean.class, boolean.class);

    private boolean installed;

    private static CodeTransform prependGuard(int slot) {
        return new CodeTransform() {
            @Override
            public void atStart(CodeBuilder builder) {
                builder.loadConstant(slot)
                        .invokestatic(HOOKS, "handle", MethodTypeDesc.of(MH, ClassDesc.ofDescriptor("I")))
                        .aload(1).iload(2).iload(3)
                        .aload(0).getfield(DECODER, "isURL", ClassDesc.ofDescriptor("Z"))
                        .aload(0).getfield(DECODER, "isMIME", ClassDesc.ofDescriptor("Z"))
                        .invokevirtual(MH, "invokeExact", MethodTypeDesc.ofDescriptor("([BIIZZ)V"));
            }

            @Override
            public void accept(CodeBuilder builder, CodeElement element) {
                builder.with(element);
            }
        };
    }

    @Override
    public void install(Context ctx) throws Exception {
        Class<?> decoder = Class.forName("java.util.Base64$Decoder", false, null);
        Method method = decoder.getDeclaredMethod("decode0", byte[].class, int.class, int.class, byte[].class);
        if (method.getReturnType() != int.class || !Modifier.isPrivate(method.getModifiers())
                || decoder.getDeclaredField("isURL").getType() != boolean.class
                || decoder.getDeclaredField("isMIME").getType() != boolean.class
                || !ctx.instrumentation().isRetransformClassesSupported()
                || !ctx.instrumentation().isModifiableClass(decoder)) {
            throw new IllegalStateException("Base64.Decoder does not match this guard");
        }
        MethodHandle check = MethodHandles.lookup().findStatic(GuardCheck.class, "check", CHECK);
        int slot = ctx.hook("check", check, MethodHandles.empty(CHECK));
        CodeTransform guard = prependGuard(slot);
        AtomicBoolean transformed = new AtomicBoolean();
        ctx.transform(TARGET, new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader, String className, Class<?> redefining,
                                    ProtectionDomain domain, byte[] bytes) {
                ClassFile cf = ClassFile.of();
                ClassModel model = cf.parse(bytes);
                long matches = model.methods().stream().filter(m -> m.methodName().equalsString("decode0")
                        && m.methodType().equalsString("([BII[B)I")).count();
                if (matches != 1) throw new IllegalStateException("decode0 signature changed");
                byte[] result = cf.transformClass(model, ClassTransform.transformingMethodBodies(
                        m -> m.methodName().equalsString("decode0") && m.methodType().equalsString("([BII[B)I"),
                        guard));
                transformed.set(true);
                return result;
            }
        });
        ctx.retransform(decoder);
        if (!transformed.get()) throw new IllegalStateException("decode0 was not transformed");
        installed = true;
        System.err.println("Base64 guard installed on java.util.Base64$Decoder.decode0");
    }

    @Override
    public void uninstall() {
        if (installed)
            System.err.println("Base64 guard removed from java.util.Base64$Decoder.decode0");
    }
}
