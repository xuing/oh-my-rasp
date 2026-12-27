// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.impl;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Metrics;
import com.shirudo.agent.hooks.v1.ShirudoHooks;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/* What one installed shield set up through the agent, to take down again. */
final class ShieldContext implements Context {
	private final Agent agent;
	private final String name;
	private final boolean attached;
	private final List<Integer> slots = new ArrayList<>();
	private final Set<String> classNames = new HashSet<>();
	/*
	 * The first failure of a transformer of the shield. The class it threw
	 * on runs without the shield's change, so the shield counts as failed
	 * until the agent installs it again, with a new context.
	 */
	private volatile IllegalStateException transformFailure;
	/* Whether the agent counts the shield as installed. */
	private volatile boolean live;

	ShieldContext(Agent agent, String name, boolean attached) {
		this.agent = agent;
		this.name = name;
		this.attached = attached;
	}

	@Override
	public String name() {
		return name;
	}

	@Override
	public boolean attached() {
		return attached;
	}

	@Override
	public Instrumentation instrumentation() {
		return agent.inst;
	}

	@Override
	public synchronized int hook(String key, MethodHandle impl, MethodHandle fallback) {
		int slot = ShirudoHooks.register(agent.capability, name + "/" + key, fallback);

		ShirudoHooks.bind(agent.capability, slot, impl);
		slots.add(slot);
		return slot;
	}

	@Override
	public synchronized void transform(String className, ClassFileTransformer t) {
		if (className == null || t == null)
			throw new NullPointerException();
		classNames.add(className);
		agent.dispatcher.add(className, this, t);
	}

	@Override
	public void retransform(Class<?>... classes) throws Exception {
		agent.inst.retransformClasses(classes);
		checkTransforms();
	}

	/*
	 * A transformer of the shield threw. Runs wherever a class loads or is
	 * retransformed, so it takes no lock: Agent.apply() reads the failure
	 * again after it sets the digest.
	 */
	void transformFailed(String className, Throwable t) {
		if (transformFailure == null)
			transformFailure = new IllegalStateException("failed to transform " + className + ": " + t, t);
		if (live) {
			System.clearProperty(Agent.PROPERTY + "." + name);
			System.clearProperty(Agent.PROPERTY);
		}
	}

	Throwable transformFailure() {
		return transformFailure;
	}

	void checkTransforms() {
		IllegalStateException f = transformFailure;

		if (f != null)
			throw new IllegalStateException(f.getMessage(), f.getCause());
	}

	void setLive(boolean on) {
		live = on;
	}

	@Override
	public Metrics metrics() {
		return agent.reporter;
	}

	/*
	 * The hooks first: from then on rewritten code that still runs calls
	 * the fallbacks. The classes the shield named go back to their bytes
	 * without it once its transformers are gone.
	 */
	synchronized void unbindHooks() {
		for (int slot : slots)
			ShirudoHooks.unbind(agent.capability, slot);
		slots.clear();
	}

	void restoreClasses() throws Exception {
		Set<String> names;
		List<Class<?>> loaded = new ArrayList<>();

		synchronized (this) {
			agent.dispatcher.removeAll(this);
			names = new HashSet<>(classNames);
			classNames.clear();
		}
		if (names.isEmpty())
			return;
		for (Class<?> c : agent.inst.getAllLoadedClasses()) {
			if (names.contains(c.getName().replace('.', '/')) && agent.inst.isModifiableClass(c))
				loaded.add(c);
		}
		if (!loaded.isEmpty())
			agent.inst.retransformClasses(loaded.toArray(new Class<?>[0]));
	}
}
