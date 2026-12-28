// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.impl;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/*
 * When this JVM's process started, in clock ticks since boot, the unit in
 * which the index says when a held shield was loaded. Java 8 has no other
 * way to it than /proc without the java.management module.
 */
final class StartTime {
	static final long UNKNOWN = -1;
	/* starttime is field 22 of the line, and the state, field 3, follows the name. */
	private static final int AFTER_NAME = 22 - 3;

	private StartTime() {
	}

	static long ofThisJvm() {
		try {
			return parse(new String(Files.readAllBytes(Paths.get("/proc/self/stat")),
						StandardCharsets.ISO_8859_1));
		} catch (IOException | RuntimeException e) {
			return UNKNOWN;
		}
	}

	/* The process's name, in parentheses, may itself hold spaces and parentheses. */
	static long parse(String stat) {
		int name = stat.lastIndexOf(") ");

		if (name < 0)
			return UNKNOWN;

		String[] f = stat.substring(name + 2).split(" ", -1);

		if (f.length <= AFTER_NAME || !f[AFTER_NAME].matches("[0-9]{1,18}"))
			return UNKNOWN;
		return Long.parseLong(f[AFTER_NAME]);
	}
}
