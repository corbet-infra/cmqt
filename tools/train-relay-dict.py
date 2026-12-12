#!/usr/bin/env python3
"""Train the zstd dictionary of relay datagram format v5 from sample line protocol.

usage: train-relay-dict.py lines.sample crates/cmqt-relay/dict/relay-v5.zdict
The input is the neutral sample made by `tools/gen-relay-sample.py` (made-up hosts, documentation
addresses, example paths). Never train on recorded traffic of a real system: a dictionary carries
fragments of its training text, and this file is published. Retrain, then bump the format version
if the dictionary changes (docs/relay-datagram.md).
Needs python-zstandard (run with `python3 -I`).
"""
import sys
import zstandard as z

CHUNK = 60  # lines per training sample, about one datagram's worth
DICT_ID = 5
SIZE = 65536
lines = open(sys.argv[1], "rb").read().splitlines(keepends=True)
samples = [b"".join(lines[i:i + CHUNK]) for i in range(0, len(lines), CHUNK)]
d = z.train_dictionary(SIZE, samples, dict_id=DICT_ID)
open(sys.argv[2], "wb").write(d.as_bytes())
print(f"{len(samples)} samples, dictionary {len(d.as_bytes())} bytes, id {DICT_ID}")
