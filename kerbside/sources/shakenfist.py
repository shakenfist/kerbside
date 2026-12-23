import importlib
import json
import time
from shakenfist_utilities import logs

from kerbside.sources import base
from kerbside import db
from kerbside.config import config
from kerbside import util


LOG, _ = logs.setup(__name__, **util.configure_logging())


class NodeMapMismatch(Exception):
    pass


SHAKENFIST_CLIENT = None


def _build_client(source_args, namespace):
    return SHAKENFIST_CLIENT.Client(
        base_url=source_args['url'], namespace=namespace,
        key=source_args['password'],
        async_strategy=SHAKENFIST_CLIENT.ASYNC_BLOCK)


def _signing_keys_absent(e):
    """Does this key fetch failure mean "no signing keys" rather than "broken"?

    Two shapes are a normal state rather than a fault, and both are likely
    on an upgrade:

    * ``ResourceNotFoundException`` -- Shaken Fist's ``/admin/vditokenpubkey``
      returns 404 until an operator has run
      ``sf-ctl ensure-kerbside-signing-key``, and nothing on the Shaken Fist
      side creates the signing material lazily. A cluster older than the
      release that added the endpoint answers the same way.
    * ``AttributeError`` -- a shakenfist-client older than 0.8.3 has no
      ``get_vdi_token_public_keys()``. The client is deliberately not a
      runtime dependency (it is imported by name, see pyproject.toml), so
      any version at all can be installed alongside kerbside.

    Neither warrants a warning; both leave token exchange unavailable for
    this source, which is what the caller logs.
    """
    not_found = getattr(SHAKENFIST_CLIENT, 'ResourceNotFoundException', None)
    if not_found is not None and isinstance(e, not_found):
        return True
    return isinstance(e, AttributeError)


class ShakenFistSource(base.BaseSource):
    def __init__(self, **kwargs):
        global SHAKENFIST_CLIENT

        self.args = kwargs
        self.discovered_ca_cert = None
        self.errored = False

        if not SHAKENFIST_CLIENT:
            try:
                SHAKENFIST_CLIENT = importlib.import_module(
                    'shakenfist_client.apiclient')
            except Exception as e:
                LOG.error('Failed to import Shaken Fist client: %s' % e)
                self.errored = True
                return

        # Fetch the cluster CA certificate
        system_client = self._make_client('system')
        self.discovered_ca_cert = system_client.get_cluster_cacert()

        # Check we agree on CA certificates
        if self.discovered_ca_cert.rstrip() != self.args['ca_cert'].rstrip():
            LOG.warning('CA certificate verification failed for source %s.'
                        % self.args['source'])
            LOG.warning('Discovered: %s' % self.discovered_ca_cert.replace('\n', '\\n'))
            LOG.warning('Configured: %s' % self.args['ca_cert'].replace('\n', '\\n'))
            self.errored = True
            return

        # Cache the cluster's VDI token signing public keys so offline
        # console-token verification never has to call Shaken Fist on the
        # hot path.
        #
        # A failure here deliberately does NOT error the source. Token
        # exchange is an optional feature layered on top of scraping;
        # scraping is this source's core job and predates it. An errored
        # source is skipped entirely by main._parse_sources(), which then
        # treats every console it did not re-see this tick as gone -- so
        # erroring here deleted the source's whole console inventory,
        # breaking the direct and proxy console routes, which have nothing
        # to do with tokens. Degrade the optional feature instead, exactly
        # as an absent spice_server_cert_subject degrades host subject
        # enforcement in __call__ below.
        try:
            self.fetch_signing_keys()
        except Exception as e:
            if _signing_keys_absent(e):
                LOG.info('Source %s publishes no VDI console token signing '
                         'keys, so token exchange is unavailable for it: %s'
                         % (self.args['source'], e))
            else:
                LOG.warning('Failed to fetch signing keys for source %s, so '
                            'token exchange is unavailable for it until a '
                            'later fetch succeeds: %s'
                            % (self.args['source'], e))

    def _make_client(self, namespace):
        return _build_client(self.args, namespace)

    def fetch_signing_keys(self):
        # Fetch this cluster's VDI token signing public keys and cache them
        # in the DB for offline JWT verification. Symmetric with the
        # get_cluster_cacert() fetch above.
        keys = self._make_client('system').get_vdi_token_public_keys()
        db.upsert_sf_token_keys(
            self.args['source'], json.dumps(keys), time.time())

    def __call__(self):
        if not SHAKENFIST_CLIENT:
            LOG.warning('Ignoring source %s due to missing shakenfist-client.'
                        % self.args['source'])
            return

        # We need to be an admin user to lookup the hypervisors
        system_client = self._make_client('system')

        # Shaken Fist identifies nodes by UUID: an instance's ``node`` field
        # is a node UUID (taken from its placement), whereas a node's ``name``
        # is its fqdn. Key the map by UUID so ``inst['node']`` resolves; keying
        # by name never matches and every console is dropped as "node not in
        # the node map".
        nodes = {}
        for node in system_client.get_nodes():
            nodes[node['uuid']] = node

        # Discover instances. Under the system credential we scrape the
        # whole cluster so every namespace's consoles are reachable;
        # otherwise the credential's own namespace is scraped, which is
        # the natural behaviour of a non-system client.
        if self.args['username'] == 'system':
            instances = system_client.get_instances(all=True)
        else:
            namespaced_client = self._make_client(self.args['username'])
            instances = namespaced_client.get_instances()

        # Instances that passed the state and VDI filters, and those of them
        # whose node was missing from the node map.
        candidates = 0
        unmapped = []

        for inst in instances:
            log = LOG.with_fields({
                    'uuid': inst['uuid'],
                    'state': inst['state'],
                    'video': inst['video']
                    })

            if inst['state'] != 'created':
                log.debug('Ignoring instance in incorrect state')
                continue
            if not inst['video']['vdi'].startswith('spice'):
                log.debug('Ignoring instance with incorrect VDI type')
                continue

            candidates += 1
            node = nodes.get(inst['node'])
            if not node:
                log.with_fields({'node': inst['node']}).debug(
                    'Ignoring instance whose node is not in the node map')
                unmapped.append(inst['node'])
                continue

            # Pin the backend TLS leg to the hypervisor's SPICE server
            # certificate subject, which Shaken Fist publishes per node.
            # Absent (an older cluster, or a node with no cert) leaves
            # host_subject None, so the proxy skips host-subject
            # enforcement for that backend rather than failing. The
            # optional synthesize_host_subject flag lets an operator on
            # the stock cn=hostname PKI enable enforcement before the
            # node-side change is deployed; it is off by default because
            # synthesis only matches that PKI and a miss would wrongly
            # reject the backend.
            host_subject = node.get('spice_server_cert_subject') or None
            if not host_subject and self.args.get('synthesize_host_subject'):
                host_subject = 'CN=%s' % node['fqdn']

            yield {
                'uuid': inst['uuid'],
                'source': self.args['source'],
                'hypervisor': node['fqdn'],
                'hypervisor_ip': node['ip'],
                'insecure_port': inst['vdi_port'],
                'secure_port': inst['vdi_tls_port'],
                'name': '%s.%s' % (inst['name'], inst['namespace']),
                'host_subject': host_subject
            }

        # One instance whose node was deleted between the two API calls is
        # expected. Every instance missing is not: that is the node map and
        # the instances disagreeing about how nodes are named, which is how
        # #201 dropped every console for a month with nothing above debug.
        # Raise rather than return, so the caller marks the source errored
        # and keeps its known consoles. A scrape that returns normally is
        # taken as a full enumeration, and every console it did not yield
        # would be deleted (issue #410).
        if unmapped and len(unmapped) == candidates:
            raise NodeMapMismatch(
                'none of %d SPICE instances on source %s resolved to a node: '
                'the node map has %d nodes, instances reference %s'
                % (candidates, self.args['source'], len(nodes),
                   ', '.join(sorted(set(unmapped))[:5])))
        if unmapped:
            LOG.with_fields({
                'source': self.args['source'],
                'candidates': candidates,
                'unmapped': len(unmapped),
                'nodes': sorted(set(unmapped))[:5]
                }).warning('Some SPICE instances reference nodes missing '
                           'from the node map and were skipped')


def refresh_all_signing_keys():
    """Refetch and cache every shakenfist source's signing keys.

    This is the rotation / refetch-once path that
    sf_token.verify_sf_token invokes when it sees an unknown kid; it is the
    only place console-token verification touches Shaken Fist. A per-source
    failure is logged and skipped so one unreachable cluster cannot block
    refreshing the others.
    """
    global SHAKENFIST_CLIENT
    if not SHAKENFIST_CLIENT:
        try:
            SHAKENFIST_CLIENT = importlib.import_module(
                'shakenfist_client.apiclient')
        except Exception as e:
            LOG.error('Failed to import Shaken Fist client: %s' % e)
            return

    with open(config.SOURCES_PATH) as f:
        sources = util.load_sources(f) or []

    for source in sources:
        if source.get('type') != 'shakenfist':
            continue
        try:
            keys = _build_client(source, 'system').get_vdi_token_public_keys()
            db.upsert_sf_token_keys(
                source['source'], json.dumps(keys), time.time())
        except Exception as e:
            LOG.warning('Failed to refresh signing keys for source %s: %s'
                        % (source.get('source'), e))
