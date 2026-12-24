"""Check a rendered file is a recorded template with this run's values filled in."""

import os
import sys

with open(sys.argv[1]) as f:
    expected = f.read()
for key, name in (('WORK', 'RENDER_WORK'), ('SYSTEM_KEY', 'SYSTEM_KEY'),
                  ('SEED', 'SEED'), ('SQL_SECRET', 'SQL_SECRET')):
    expected = expected.replace('@%s@' % key, os.environ[name])
with open(sys.argv[2]) as f:
    lines = f.read().split('\n')
if not all(line.startswith('# ') for line in lines[:2]):
    sys.exit('%s does not start with its two comment lines' % sys.argv[2])
if '\n'.join(lines[2:]) != expected:
    # The line numbers only: the file holds secrets.
    got = lines[2:]
    want = expected.split('\n')
    differ = [str(i + 3) for i in range(max(len(got), len(want)))
              if i >= len(got) or i >= len(want) or got[i] != want[i]]
    sys.exit('%s differs from the earlier render at lines %s'
             % (sys.argv[2], ', '.join(differ)))
