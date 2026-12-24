"""Ask about, or change, the kerbside_sources of a vars file.

    edit-sources.py count VARS                  how many sources it has
    edit-sources.py index TYPE VARS             the position of its first source of TYPE
    edit-sources.py duplicate INDEX VARS        it, with that source appended again
    edit-sources.py retype INDEX TYPE VARS      it, with that source given TYPE
"""

import json
import sys

command, *args, path = sys.argv[1:]
with open(path) as f:
    sources = json.load(f)['kerbside_sources']

if command == 'count':
    print(len(sources))
elif command == 'index':
    print(next(n for n, source in enumerate(sources) if source['type'] == args[0]))
elif command == 'duplicate':
    print(json.dumps({'kerbside_sources': sources + [sources[int(args[0])]]}))
elif command == 'retype':
    sources[int(args[0])]['type'] = args[1]
    print(json.dumps({'kerbside_sources': sources}))
else:
    sys.exit('unknown command %r' % command)
