"""Write the extra vars bootstrap-stubs.sh runs bootstrap with."""

import json
import os
import sys

env = os.environ
with open(sys.argv[1], 'w') as f:
    json.dump({
        'kerbside_sources': [{
            'source': 'sf', 'type': 'shakenfist',
            'url': 'http://localhost:13000', 'username': 'system',
            'password': env['SYSTEM_KEY'], 'ca_cert': 'ca'}],
        'kerbside_state_dir': env['STATE'],
        'kerbside_venv': env['BVENV'],
        'kerbside_user': env['USER_NAME'],
        'kerbside_group': env['GROUP_NAME'],
        'kerbside_file_owner': env['USER_NAME'],
        'kerbside_file_group': env['GROUP_NAME'],
    }, f, indent=2)
