// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.MethodModel;
import java.lang.classfile.MethodTransform;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.security.ProtectionDomain;
import java.util.concurrent.atomic.AtomicInteger;

/*
 * The rewrite of PinRewriter with the Class-File API of the JVM it runs
 * in, for JVMs of release 24 or newer. build.sh compiles it for release
 * 24, apart from the rest of the agent, and PinRewriter loads it by name
 * only on such a JVM.
 */
final class ClassFilePinRewriter extends PinRewriter {
	private static final ClassDesc HOOKS_DESC = ClassDesc.ofInternalName(HOOKS);
	private static final ClassDesc MH_DESC = ClassDesc.ofInternalName(MH);

	ClassFilePinRewriter(int nameSlot, int providerSlot) {
		super(nameSlot, providerSlot);
	}

	@Override
	String with() {
		return "the Class-File API";
	}

	private static boolean is(MethodModel m, String desc) {
		return m.methodName().equalsString("getInstance") && m.methodType().equalsString(desc);
	}

	private static CodeTransform redirect(int slot, String desc, AtomicInteger count) {
		MethodTypeDesc type = MethodTypeDesc.ofDescriptor(desc);

		return new CodeTransform() {
			@Override
			public void atStart(CodeBuilder b) {
				b.loadConstant(slot)
					.invokestatic(HOOKS_DESC, "handle", MethodTypeDesc.ofDescriptor(HANDLE_DESC))
					.aload(0).aload(1).invokevirtual(MH_DESC, "invokeExact", type).astore(1);
				count.incrementAndGet();
			}

			@Override
			public void accept(CodeBuilder b, CodeElement e) {
				b.with(e);
			}
		};
	}

	@Override
	public byte[] transform(ClassLoader loader, String className, Class<?> redefining,
				ProtectionDomain domain, byte[] bytes) {
		if (!TARGET.equals(className))
			return null;

		try {
			AtomicInteger count = new AtomicInteger();
			ClassFile cf = ClassFile.of();
			ClassModel model = cf.parse(bytes);
			/*
			 * One transform picks each method's rewrite: two
			 * transformingMethodBodies chained with andThen never run
			 * the first one's atStart.
			 */
			CodeTransform byName = redirect(nameSlot, NAME_DESC, count);
			CodeTransform byObject = redirect(providerSlot, OBJECT_DESC, count);
			byte[] out = cf.transformClass(model, (cb, e) -> {
				if (e instanceof MethodModel m && is(m, BY_NAME))
					cb.transformMethod(m, MethodTransform.transformingCode(byName));
				else if (e instanceof MethodModel m && is(m, BY_OBJECT))
					cb.transformMethod(m, MethodTransform.transformingCode(byObject));
				else
					cb.with(e);
			});

			if (count.get() != 2)
				throw new IllegalStateException("SSLContext.getInstance: patched " + count.get()
								+ " overloads, expected 2");
			patched = count.get();
			return out;
		} catch (Throwable e) {
			/* The JVM swallows what a transformer throws. */
			failure = e;
			return null;
		}
	}
}
