// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.impl;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/*
 * The Shirudo-Shield-Affects of a shield's manifest: the Java versions a
 * shield guards, as ranges separated by spaces, "<low>..<high>", "<low>.."
 * or "..<high>". A version is one to four numbers joined by dots, the
 * first 8 or more. A JVM is within a range when its first numbers, as
 * many as an end has, are not below the low end nor above the high end,
 * so that ..21.0.6 takes 21.0.6.1 in. jar_shield_affects() of shirudo
 * checks the same form when it signs the jar.
 */
final class Affects {
	private static final int PARTS_MAX = 4;
	private static final int DIGITS_MAX = 9;

	private Affects() {
	}

	/* The ranges of value, each {low, high} with null for an open end; null when value is not of the form. */
	static List<int[][]> parse(String value) {
		List<int[][]> ranges = new ArrayList<>();

		for (String token : value.split(" ")) {
			if (token.isEmpty())
				continue;

			int dots = token.indexOf("..");

			if (dots < 0 || token.indexOf("..", dots + 1) >= 0)
				return null;

			String lowText = token.substring(0, dots);
			String highText = token.substring(dots + 2);
			int[] low = lowText.isEmpty() ? null : rangeEnd(lowText);
			int[] high = highText.isEmpty() ? null : rangeEnd(highText);

			if ((low == null && !lowText.isEmpty()) || (high == null && !highText.isEmpty())
			    || (low == null && high == null))
				return null;
			if (low != null && high != null && compare(low, high, Math.min(low.length, high.length)) > 0)
				return null;
			ranges.add(new int[][] { low, high });
		}
		return ranges.isEmpty() ? null : ranges;
	}

	/* The version a java.version gives, 1.8.0_441 as 8.0.441; null when it reads as neither form. */
	static int[] version(String javaVersion) {
		if (javaVersion == null)
			return null;

		String v = javaVersion;

		if (v.startsWith("1.")) {
			/* Java 8: 1.8.0_441 is release 8, update 441. */
			int under = v.indexOf('_');

			v = under < 0 ? v.substring(2) : v.substring(2, under) + "." + v.substring(under + 1);
		}

		int end = 0;

		while (end < v.length() && (Character.isDigit(v.charAt(end)) || v.charAt(end) == '.'))
			end++;
		return jvmNumbers(v.substring(0, end));
	}

	static boolean within(List<int[][]> ranges, int[] version) {
		for (int[][] r : ranges) {
			if ((r[0] == null || compare(version, r[0], r[0].length) >= 0)
			    && (r[1] == null || compare(version, r[1], r[1].length) <= 0))
				return true;
		}
		return false;
	}

	/* The first n numbers of a against b's, a's missing ones as 0. */
	private static int compare(int[] a, int[] b, int n) {
		for (int i = 0; i < n; i++) {
			int x = i < a.length ? a[i] : 0;

			if (x != b[i])
				return x < b[i] ? -1 : 1;
		}
		return 0;
	}

	/* An end of a range: no sign, no leading zero, the first number 8 or more. */
	private static int[] rangeEnd(String text) {
		int[] parts = parts(text, true);

		return parts != null && parts[0] >= 8 ? parts : null;
	}

	/* The numbers of a java.version, of which the ranges compare the first four at most. */
	private static int[] jvmNumbers(String text) {
		int[] parts = parts(text, false);

		return parts != null && parts.length > PARTS_MAX ? Arrays.copyOf(parts, PARTS_MAX) : parts;
	}

	private static int[] parts(String text, boolean strict) {
		String[] fields = text.split("\\.", -1);

		if (text.isEmpty() || (strict && fields.length > PARTS_MAX))
			return null;

		int[] parts = new int[fields.length];

		for (int i = 0; i < fields.length; i++) {
			String f = fields[i];

			if (f.isEmpty() || f.length() > DIGITS_MAX || (strict && f.length() > 1 && f.charAt(0) == '0'))
				return null;
			for (int j = 0; j < f.length(); j++)
				if (f.charAt(j) < '0' || f.charAt(j) > '9')
					return null;
			parts[i] = Integer.parseInt(f);
		}
		return parts;
	}
}
