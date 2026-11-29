#!/usr/bin/env python3
# Recover V8 (xorshift128+) Math.random() state from >=4 sequential outputs and predict the next value.
# Ported from PwnFunction/v8-randomness-predictor to read the observed outputs from argv instead of an
# in-file edit, so `insecure-randomness` can invoke it non-interactively. Verified against Node v20:
# five sequential Math.random() outputs predict the sixth exactly.
import struct
import sys

import z3

seq = [float(x) for x in sys.argv[1:]]
if len(seq) < 4:
    sys.exit("usage: v8_random_predict.py <v0> <v1> <v2> <v3> [<v4> ...]  # >=4 sequential Math.random()")

# V8 fills a 64-entry cache and serves it LIFO, so the observed order is the reverse of generation order.
seq = seq[::-1]

solver = z3.Solver()
se_state0, se_state1 = z3.BitVecs("se_state0 se_state1", 64)
s0, s1 = se_state0, se_state1
for value in seq:
    a, b = s0, s1
    s0 = b
    a ^= a << 23
    a ^= z3.LShR(a, 17)
    a ^= b
    a ^= z3.LShR(b, 26)
    s1 = a
    mantissa = struct.unpack("<Q", struct.pack("d", value + 1))[0] & ((1 << 52) - 1)
    solver.add(int(mantissa) == z3.LShR(s0, 12))

if solver.check() != z3.sat:
    sys.exit("unsat — the inputs are not sequential V8 Math.random() outputs")

model = solver.model()
state0 = model[z3.BitVec("se_state0", 64)].as_long()
predicted = struct.unpack("d", struct.pack("<Q", (state0 >> 12) | 0x3FF0000000000000))[0] - 1
print(predicted)
