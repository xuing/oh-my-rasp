// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.hooks.v1;

import java.lang.invoke.MethodHandle;
import java.util.Arrays;

/*
 * The one class shirudo puts on the bootstrap class path. Code a shield
 * rewrites, java.base's own among it, reaches the shield through a slot
 * here:
 *
 *	ldc <slot>
 *	invokestatic ShirudoHooks.handle(I)Ljava/lang/invoke/MethodHandle;
 *	<arguments>
 *	invokevirtual MethodHandle.invokeExact(<descriptor>)
 *
 * A slot holds the shield's handle while the shield is installed and its
 * fallback otherwise, so rewritten code that still runs after an unload
 * calls the fallback and never a shield that is gone.
 *
 * Every class can see this one, so changing a slot takes the capability
 * claim() hands out once, to the agent: application code can read the
 * handles but not replace them.
 *
 * It never changes in a JVM once loaded, as nothing on the bootstrap class
 * path can be replaced: a later agent keeps this API, and one that needs
 * another puts it in a package of the next version beside this one.
 */
public final class ShirudoHooks {
	private static final Object LOCK = new Object();
	private static Object capability;
	private static String[] keys = new String[0];
	private static MethodHandle[] fallbacks = new MethodHandle[0];
	/* Replaced, never written in place: a reader takes the array once. */
	private static volatile MethodHandle[] handles = new MethodHandle[0];

	private ShirudoHooks() {
	}

	/* The capability for the agent, or null to any later caller. */
	public static Object claim() {
		synchronized (LOCK) {
			if (capability != null)
				return null;
			capability = new Object();
			return capability;
		}
	}

	private static void check(Object cap) {
		if (cap == null || cap != capability)
			throw new SecurityException("not the shirudo agent");
	}

	/*
	 * The slot of key, with fallback in it. A key registered before keeps
	 * its slot, which code rewritten for it may still name, and must come
	 * with a fallback of the same type. That fallback replaces the one
	 * before, which may be of a shield that is gone and holds its classes.
	 */
	public static int register(Object cap, String key, MethodHandle fallback) {
		synchronized (LOCK) {
			check(cap);
			if (key == null || fallback == null)
				throw new NullPointerException();
			for (int i = 0; i < keys.length; i++) {
				if (!keys[i].equals(key))
					continue;
				if (!fallbacks[i].type().equals(fallback.type()))
					throw new IllegalArgumentException(key + " is registered as " + fallbacks[i].type());

				MethodHandle before = fallbacks[i];

				fallbacks[i] = fallback;
				if (handles[i] == before)
					store(i, fallback);
				return i;
			}

			int slot = keys.length;

			keys = Arrays.copyOf(keys, slot + 1);
			fallbacks = Arrays.copyOf(fallbacks, slot + 1);
			keys[slot] = key;
			fallbacks[slot] = fallback;
			store(slot, fallback);
			return slot;
		}
	}

	/* Puts h in slot, which must be of its fallback's type. */
	public static void bind(Object cap, int slot, MethodHandle h) {
		synchronized (LOCK) {
			check(cap);
			if (slot < 0 || slot >= keys.length)
				throw new IndexOutOfBoundsException("no slot " + slot);
			if (!h.type().equals(fallbacks[slot].type()))
				throw new IllegalArgumentException(keys[slot] + " takes " + fallbacks[slot].type()
								   + ", not " + h.type());
			store(slot, h);
		}
	}

	/* Puts the fallback back in slot. */
	public static void unbind(Object cap, int slot) {
		synchronized (LOCK) {
			check(cap);
			if (slot < 0 || slot >= keys.length)
				throw new IndexOutOfBoundsException("no slot " + slot);
			store(slot, fallbacks[slot]);
		}
	}

	private static void store(int slot, MethodHandle h) {
		MethodHandle[] next = Arrays.copyOf(handles, keys.length);

		next[slot] = h;
		handles = next;
	}

	/* For rewritten code: what slot holds now. */
	public static MethodHandle handle(int slot) {
		return handles[slot];
	}
}
