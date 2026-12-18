# txformat — transaction-format parity oracle

One independent yardstick for every transaction serialization in the
repository: the inventory, the agreements pinned by test, and the
eleven named divergences live in [TX_FORMAT.md](TX_FORMAT.md).
[oracle.py](oracle.py) holds the strict reference parser, the
adapters that normalize every importable parser to one shape, the
vectors built by importing the real producers, and the adversarial
mutations. It edits nothing it judges and no module adopted anything
from it yet; unifying the formats is a decision this area supplies
the evidence for, not one it makes.

Run: `python3 -m unittest discover -s prototype/txformat/tests`
