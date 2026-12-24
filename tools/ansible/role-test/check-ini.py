"""Check a rendered kerbside.ini has each KEY=VALUE given, as kerbside/config.py would read it."""

import argparse
import configparser
import sys

cli = argparse.ArgumentParser(description=__doc__)
cli.add_argument('--absent', metavar='TEXT', help='no setting may have TEXT in its name')
cli.add_argument('--after', metavar='KEY', help='every setting given must come after KEY')
cli.add_argument('path')
cli.add_argument('settings', nargs='+', metavar='KEY=VALUE')
args = cli.parse_args()

# Interpolation off, as config.py has it: every value is literal. Strict, so a
# setting written twice is an error -- caught here, because a traceback in the
# role test's log reads as a crash rather than as this checker's verdict.
parser = configparser.ConfigParser(interpolation=None)
try:
    read = parser.read(args.path)
except configparser.Error as e:
    sys.exit(f'kerbside.ini could not be read: {e}')
if read != [args.path]:
    sys.exit('kerbside.ini could not be read')
if parser.sections() != ['kerbside']:
    sys.exit(f'kerbside.ini has sections {parser.sections()}')
values = dict(parser.items('kerbside'))
order = list(values)

if args.after and args.after not in values:
    sys.exit(f'kerbside.ini has no {args.after}')
for setting in args.settings:
    key, want = setting.split('=', 1)
    if values.get(key) != want:
        sys.exit(f'{key} reads back as {values.get(key)!r}, not {want!r}')
    if args.after and order.index(key) < order.index(args.after):
        sys.exit(f'{key} is written before {args.after}')
if args.absent:
    found = [key for key in values if args.absent in key]
    if found:
        sys.exit(f'kerbside.ini has settings it should not: {found}')
