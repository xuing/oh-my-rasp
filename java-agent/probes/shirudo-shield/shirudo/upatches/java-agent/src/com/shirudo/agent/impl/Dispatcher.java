// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.impl;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/*
 * The agent's one transformer. The JVM calls it for every class it loads
 * or retransforms; a class no shield named costs one lookup, and a class
 * a shield named goes through that shield's transformers in the order the
 * shields installed.
 */
final class Dispatcher implements ClassFileTransformer {
	static final class Entry {
		final ShieldContext owner;
		final ClassFileTransformer transformer;

		Entry(ShieldContext owner, ClassFileTransformer transformer) {
			this.owner = owner;
			this.transformer = transformer;
		}
	}

	/* Replaced, never changed in place, so transform() reads it without a lock. */
	private volatile Map<String, List<Entry>> byClass = Collections.emptyMap();

	synchronized void add(String className, ShieldContext owner, ClassFileTransformer t) {
		Map<String, List<Entry>> next = new HashMap<>(byClass);
		List<Entry> list = new ArrayList<>(next.getOrDefault(className, Collections.<Entry>emptyList()));

		list.add(new Entry(owner, t));
		next.put(className, Collections.unmodifiableList(list));
		byClass = Collections.unmodifiableMap(next);
	}

	synchronized void removeAll(ShieldContext owner) {
		Map<String, List<Entry>> next = new HashMap<>();

		for (Map.Entry<String, List<Entry>> e : byClass.entrySet()) {
			List<Entry> kept = new ArrayList<>();

			for (Entry x : e.getValue())
				if (x.owner != owner)
					kept.add(x);
			if (!kept.isEmpty())
				next.put(e.getKey(), Collections.unmodifiableList(kept));
		}
		byClass = Collections.unmodifiableMap(next);
	}

	/*
	 * A transformer that throws leaves the class as the shields before it
	 * made it: a shield never stops a class from loading. Its shield
	 * counts as failed from then on.
	 */
	@Override
	public byte[] transform(ClassLoader loader, String className, Class<?> redefining,
				ProtectionDomain domain, byte[] bytes) {
		List<Entry> list = className == null ? null : byClass.get(className);
		byte[] current = bytes;

		if (list == null)
			return null;
		for (Entry e : list) {
			try {
				byte[] out = e.transformer.transform(loader, className, redefining, domain, current);

				if (out != null)
					current = out;
			} catch (Throwable t) {
				System.err.println("shirudo agent: " + e.owner.name() + " failed to transform "
						   + className + ": " + t);
				e.owner.transformFailed(className, t);
			}
		}
		return current == bytes ? null : current;
	}
}
