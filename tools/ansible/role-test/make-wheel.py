"""Write a stand-in wheel: a zip whose bytes depend only on its name and content."""

import os
import sys
import zipfile

path, content = sys.argv[1:]
if os.path.basename(path).startswith('kerbside_proxy-'):
    members = {'kerbside-proxy': content}
else:
    members = {'kerbside/__init__.py': content, 'kerbside/db.py': content}
with zipfile.ZipFile(path, 'w') as z:
    for name, text in members.items():
        z.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)), text + '\n')
