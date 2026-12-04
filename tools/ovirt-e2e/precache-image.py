#!/usr/bin/env python3

"""Fetch the oVirt lane's base image into the under-cloud before it is needed.

The oVirt lane boots its engine guest from rocky:8, a 1.9 GB image, in the
runner's own throwaway namespace, so the under-cloud fetches it afresh from
images.shakenfist.com on every run. That fetch used to start only when the
instance did, as a dependency of the instance's start operation, and
Shaken Fist gives a start about six minutes of dependency waiting
(DEPENDENCY_DEFER_BUDGET) before it abandons the start. Green runs took
four minutes to fetch the image; slow ones took ten, and three merge queue
runs in October 2026 failed in "Build infrastructure" that way, reported as
"not created within 598 second timeout (last state: initial)" -- which
read as a capacity problem and was filed as one (#284).

This asks the under-cloud to cache the image as an artifact in the same
namespace, which is the artifact the instance's disk then resolves to, and
waits for it. A cache request is a fetch operation of its own with nothing
to wait for, so no defer budget applies to it, and the instance's start
then finds the image already in the cluster.

It never fails the job. Pre-caching is an optimisation: when it cannot be
done, "Build infrastructure" still fetches the image itself, as it did
before, and fails or passes on its own merits. Problems are reported as
GitHub Actions warnings.

While it waits it logs state changes and a heartbeat a minute, rather than
a line per poll. On a timeout it says which of two failures it was --
still `initial` means no worker ever took the fetch, so the problem is
under-cloud queueing (#773); still `creating` means the fetch started but
crawled, so the problem is download speed (#284) -- and dumps the artifact
record it last read. The record is printed in full because the field worth
reading is the one nobody thought to select, and the lane's artifacts are
public images from images.shakenfist.com, so nothing in one is a secret;
an artifact fetched from an authenticated source would need a filter here.

Usage:
    tools/ovirt-e2e/precache-image.py IMAGE NAMESPACE [--timeout SECONDS]

Runs with the runner's system python3, which has shakenfist_client and the
runner's under-cloud credentials, as sf-client does.
"""

import argparse
import json
import sys
import time


def warn(message):
    print(f'::warning::Pre-caching the base image: {message}')


def stuck_hint(state):
    """Say what an artifact stuck in this state at the timeout likely means."""
    if state == 'initial':
        return ('it never left initial, so no worker picked the fetch up; that is an under-cloud queueing or '
                'worker problem, not download speed')
    if state == 'creating':
        return 'it was fetching but too slowly; check the upstream mirror and the under-cloud network'
    # A state the loop does not return on and does not know -- a missing
    # 'state' key, or one Shaken Fist added since. Guessing at a cause is
    # the failure this hint exists to prevent, so do not.
    return 'that is not a state this script expects; read the artifact record below rather than guess at a cause'


def main():
    parser = argparse.ArgumentParser(description='Cache a base image in an under-cloud namespace.')
    parser.add_argument('image', help='The image URL or shorthand, e.g. rocky:8')
    parser.add_argument('namespace', help='The namespace the lane creates its instances in')
    parser.add_argument('--timeout', type=int, default=1500,
                        help='Seconds to wait for the fetch to finish (default 1500)')
    parser.add_argument('--poll', type=int, default=10, help='Seconds between checks (default 10)')
    args = parser.parse_args()

    # The reads of the response are inside the guard with the request that
    # produced them: a client that answers with something other than a
    # mapping -- None, a list, an error envelope -- must become the warning
    # this script promises, not a traceback out of main().
    try:
        from shakenfist_client import apiclient
        client = apiclient.Client()
        record = client.cache_artifact(args.image, namespace=args.namespace)
        uuid = record.get('uuid')
        state = record.get('state')
    except Exception as e:
        warn(f'the cache request failed ({e}); Build infrastructure will fetch it instead')
        return 0

    # The starting state belongs in the opening line: with the progress log
    # throttled, a fetch that leaves initial within the first poll would
    # otherwise leave no record that it was ever there.
    print(f'Caching {args.image} in namespace {args.namespace} as artifact {uuid} ({state})')
    # monotonic, not time(): every number below is a duration, and an NTP
    # step during a 25 minute wait moves a wall clock. Backwards stalls the
    # heartbeat and extends the timeout; forwards reports a timeout the
    # under-cloud never earned.
    start = time.monotonic()
    last_report = 0.0
    while True:
        if state == 'created':
            print(f'{args.image} is cached, after {time.monotonic() - start:.0f} seconds')
            return 0
        if state in ('error', 'deleted'):
            warn(f'artifact {uuid} went to state {state}; Build infrastructure will fetch it instead')
            return 0
        if time.monotonic() - start > args.timeout:
            warn(f'artifact {uuid} was still {state} after {args.timeout} seconds ({stuck_hint(state)}); '
                 'Build infrastructure will wait for it')
            # The record the loop last read, not a fresh one: a re-read costs
            # an API call against an under-cloud that is by now suspect, and
            # could disagree with the state the warning above just named.
            try:
                print('Final artifact record: ' + json.dumps(record, sort_keys=True, default=str))
            except Exception as e:
                # repr rather than nothing: this is the one branch whose
                # whole purpose is showing the record, and a record json
                # cannot encode still has a repr -- it is a decoded
                # response, so printing it cannot fail in turn.
                print(f'Could not print the final artifact record as JSON ({e}): {record!r}')
            return 0

        time.sleep(args.poll)
        previous = state
        # Again, the read of the response shares the request's guard.
        try:
            record = client.get_artifact(uuid)
            state = record.get('state')
        except Exception as e:
            warn(f'could not read artifact {uuid} ({e}); Build infrastructure will fetch it instead')
            return 0

        # Only report a change, and a heartbeat each minute, rather than a
        # line per poll. Measured from the last line printed, not from the
        # poll interval: a loop iteration takes the poll plus however long
        # the API took, and a minute boundary falling in that gap would skip
        # the heartbeat for that minute -- in exactly the struggling-API
        # case the heartbeat is there for.
        elapsed = time.monotonic() - start
        if state != previous or elapsed - last_report >= 60:
            print(f'  {elapsed:.0f}s: {state}')
            last_report = elapsed


if __name__ == '__main__':
    sys.exit(main())
