// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import org.bouncycastle.tls.NamedGroup;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/*
 * Strict mode: the agent's BCJSSE has no group but the hybrid ones.
 *
 * BCJSSE takes the groups of a connection from jdk.tls.namedGroups, which
 * it reads for each context, or from the application's SSLParameters, and
 * asks NamedGroupInfo.isActive() about each. Nothing it reads can limit
 * that choice: its algorithm constraints test a hybrid group by its two
 * parts, so they cannot refuse x25519 and keep X25519MLKEM768. This ands
 * hybrid() into each return of isActive(), in the copy of BouncyCastle the
 * agent loaded and in no other. The code it adds is straight-line, so the
 * stack map frames stay valid.
 */
public final class GroupFilter implements ClassFileTransformer {
	static final String TARGET = "org/bouncycastle/jsse/provider/NamedGroupInfo";
	private static final String SELF = "com/shirudo/pqctls/impl/GroupFilter";

	volatile boolean patched;
	volatile Throwable failure;

	/* Loads NamedGroupInfo through loader, which must rewrite it. */
	void check(ClassLoader loader) throws ClassNotFoundException {
		Class.forName(TARGET.replace('/', '.'), false, loader);
		if (!patched)
			throw new IllegalStateException("NamedGroupInfo was not rewritten", failure);
	}

	/* What the rewritten isActive() calls. */
	public static boolean hybrid(int group) {
		return group == NamedGroup.X25519MLKEM768 || group == NamedGroup.SecP256r1MLKEM768
		       || group == NamedGroup.SecP384r1MLKEM1024;
	}

	@Override
	public byte[] transform(ClassLoader loader, String className, Class<?> redefining,
				ProtectionDomain domain, byte[] bytes) {
		if (loader != GroupFilter.class.getClassLoader() || !TARGET.equals(className))
			return null;

		try {
			final int[] count = { 0, 0 };
			ClassReader reader = new ClassReader(bytes);
			ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);

			reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
				@Override
				public MethodVisitor visitMethod(int access, String name, String desc,
								 String sig, String[] exc) {
					MethodVisitor mv = super.visitMethod(access, name, desc, sig, exc);

					if (!name.equals("isActive"))
						return mv;
					count[0]++;
					return new MethodVisitor(Opcodes.ASM9, mv) {
						@Override
						public void visitInsn(int opcode) {
							if (opcode == Opcodes.IRETURN) {
								visitVarInsn(Opcodes.ALOAD, 0);
								visitMethodInsn(Opcodes.INVOKEVIRTUAL, TARGET,
										"getNamedGroup", "()I", false);
								visitMethodInsn(Opcodes.INVOKESTATIC, SELF,
										"hybrid", "(I)Z", false);
								super.visitInsn(Opcodes.IAND);
								count[1]++;
							}
							super.visitInsn(opcode);
						}
					};
				}
			}, 0);
			if (count[0] != 1 || count[1] == 0)
				throw new IllegalStateException("NamedGroupInfo.isActive: " + count[0]
								+ " methods, " + count[1] + " returns");
			patched = true;
			return writer.toByteArray();
		} catch (Throwable t) {
			/* The JVM swallows what a transformer throws. */
			failure = t;
			return null;
		}
	}
}
