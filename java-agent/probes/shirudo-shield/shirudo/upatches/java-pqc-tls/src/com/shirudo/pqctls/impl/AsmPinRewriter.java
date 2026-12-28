// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/*
 * The rewrite of PinRewriter with ASM, for JVMs of releases 8 to 23. The
 * code it adds has no branch, so the stack map frames ASM copies stay
 * valid.
 */
final class AsmPinRewriter extends PinRewriter {
	AsmPinRewriter(int nameSlot, int providerSlot) {
		super(nameSlot, providerSlot);
	}

	@Override
	String with() {
		return "ASM";
	}

	@Override
	public byte[] transform(ClassLoader loader, String className, Class<?> redefining,
				ProtectionDomain domain, byte[] bytes) {
		if (!TARGET.equals(className))
			return null;

		try {
			final int[] count = { 0 };
			ClassReader reader = new ClassReader(bytes);
			ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);

			reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
				@Override
				public MethodVisitor visitMethod(int access, String name, String desc,
								 String sig, String[] exc) {
					MethodVisitor mv = super.visitMethod(access, name, desc, sig, exc);
					final int slot;
					final String methodDesc;

					if (!name.equals("getInstance"))
						return mv;
					if (desc.equals(BY_NAME)) {
						slot = nameSlot;
						methodDesc = NAME_DESC;
					} else if (desc.equals(BY_OBJECT)) {
						slot = providerSlot;
						methodDesc = OBJECT_DESC;
					} else {
						return mv;
					}
					return new MethodVisitor(Opcodes.ASM9, mv) {
						@Override
						public void visitCode() {
							super.visitCode();
							visitLdcInsn(slot);
							visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, "handle",
									HANDLE_DESC, false);
							visitVarInsn(Opcodes.ALOAD, 0);
							visitVarInsn(Opcodes.ALOAD, 1);
							visitMethodInsn(Opcodes.INVOKEVIRTUAL, MH, "invokeExact",
									methodDesc, false);
							visitVarInsn(Opcodes.ASTORE, 1);
							count[0]++;
						}
					};
				}
			}, 0);
			if (count[0] != 2)
				throw new IllegalStateException("SSLContext.getInstance: patched " + count[0]
								+ " overloads, expected 2");
			patched = count[0];
			return writer.toByteArray();
		} catch (Throwable t) {
			/* The JVM swallows what a transformer throws. */
			failure = t;
			return null;
		}
	}
}
