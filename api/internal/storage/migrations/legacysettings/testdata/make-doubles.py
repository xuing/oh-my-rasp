#!/usr/bin/env python3
"""Writes the number texts of java_double_strings.tsv (stdout, one per line); see generate-doubles.sh.

Fixed edge cases, then seeded random ones, so that a regeneration is reproducible.
The numbers are spelled the way a JSON document can spell them; a PostgreSQL
numeric keeps their value, not their spelling.
"""
import random, struct

r = random.Random(20261219)
out = []
def add(*texts):
    out.extend(texts)

# The cases named in the review, and the borders of Double.toString's two notations.
add("8080", "-3", "1.5", "0.001", "10000000", "12345678901", "0.0001", "1e7", "1e-4", "1.0", "2.50", "100", "0", "-0.5")
add("0.00099999999999999", "0.001", "9999999.999999999", "9999999.9999999999", "10000000.5", "1e6", "999999.9", "1e-3", "0.00100000000000000002")
for e in range(-330, 330, 1):
    add("1e%d" % e)
for k in range(0, 70):
    add(str(2 ** k), str(-(2 ** k)))
add("9223372036854775807", "-9223372036854775808", "9223372036854775808", "18446744073709551616")
add("1e21", "1.5e22", "9.999999999999999E22", "1e23", "1e308", "1.7976931348623157e308", "2.2250738585072014e-308", "2.225073858507201e-308")
# Subnormals, where Java's two-digit minimum differs from the shortest digits.
add("4.9e-324", "5e-324", "1e-323", "1.5e-323", "9.9e-324", "2.5e-323", "1e-322", "3e-322", "1e-310", "3e-310", "7e-315", "1.2e-310", "4.4e-320")
# The review's counterexamples: decimals around the halfway points between the
# smallest subnormals (one of them exactly halfway, written out in full), and
# around 1 + 2^-52.
add("7.4109846876186981313e-324", "7.4109846876186981627e-324", "%de-1075" % (3 * 5 ** 1075),
    "2.4703282292062327e-324", "2.4703282292062328e-324", "%de-1075" % (5 ** 1075),
    "1.0000000000000002", "1.0000000000000001", "1.00000000000000011102230246251565404236316680908203125",
    "1.00000000000000000001")
for i in range(1, 400):
    add(repr(struct.unpack("<d", struct.pack("<Q", i))[0]))
for exp in (-320, -315, -312, -310, -309):
    for d in range(1, 10):
        add("%de%d" % (d, exp))
# Random doubles in all notations.
for _ in range(1500):
    bits = r.getrandbits(64)
    value = struct.unpack("<d", struct.pack("<Q", bits))[0]
    if value != value or value in (float("inf"), float("-inf")):
        continue
    add(repr(value))
    add("%.17g" % value)
for _ in range(600):
    add(repr(round(r.uniform(-1e4, 1e4), r.randint(0, 6))))
    add(str(r.randint(-10 ** r.randint(1, 18), 10 ** r.randint(1, 18))))
    add("%de%d" % (r.randint(1, 99999), r.randint(-30, 30)))
seen = set()
for text in out:
    if text not in seen:
        seen.add(text)
        print(text)
