"""Check a sources.yaml loads back as the kerbside_sources of a vars file, printing neither."""

import importlib.util
import json
import os
import sys

import yaml

# The checker's loader, which reads numbers as Kerbside does.
spec = importlib.util.spec_from_file_location(
    'checker', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'ansible',
                            'roles', 'kerbside', 'files', 'kerbside-check-sources.py'))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

with open(sys.argv[1]) as f:
    rendered = yaml.load(f, Loader=checker._SourcesLoader)
with open(sys.argv[2]) as f:
    wanted = json.load(f)['kerbside_sources']


def spelled(value):
    # Kerbside's loader keeps an unquoted number as the text written.
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list):
        return [spelled(v) for v in value]
    if isinstance(value, dict):
        return {k: spelled(v) for k, v in value.items()}
    return value


if len(rendered) != len(wanted):
    sys.exit(f'sources.yaml has {len(rendered)} sources, not {len(wanted)}')
for index, (got, want) in enumerate(zip(rendered, wanted)):
    if sorted(got) != sorted(want):
        sys.exit(f'source {index} has keys {sorted(got)}, not {sorted(want)}')
    for key in want:
        if got[key] != spelled(want[key]):
            sys.exit(f'source {index} {key} does not load back as given')
