"""Write the vars files the kerbside role's test cases build on; harness.sh describes them."""

import importlib.util
import json
import os
import sys

env = os.environ
work = sys.argv[1]
with open(env['SF_CA_FILE']) as f:
    sf_ca = f.read()
with open(env['OVIRT_CA_FILE']) as f:
    ovirt_ca = f.read()
with open(env['PVE_CA_FILE']) as f:
    pve_ca = f.read()


def sf_source(name, url, password, ca):
    return {'source': name, 'type': 'shakenfist', 'url': url,
            'username': 'system', 'password': password, 'ca_cert': ca}


# Shaken Fist's listener ports and its instance console range.
sf_reserved = [13000, 13001, 13005, 13006, 13007, [30000, 65535]]
ovirt = {
    'source': 'engine', 'type': 'ovirt',
    'url': 'https://engine.example.com/ovirt-engine',
    'username': 'admin@ovirt@internalsso',
    'password': env['OVIRT_PASSWORD'], 'ca_cert': ovirt_ca,
    'ca_file': env['OVIRT_CA_FILE'],
}
# A Proxmox source's username is an API token ID and its password is that
# token's secret, which is why neither looks like the others.
proxmox = {
    'source': 'pve', 'type': 'proxmox',
    'url': 'https://pve1.example.com:8006',
    'username': 'kerbside@pve!consoles',
    'password': env['PROXMOX_TOKEN_SECRET'], 'ca_cert': pve_ca,
}
openstack = {
    'source': 'kolla', 'type': 'openstack',
    'url': 'http://keystone.example.com:5000', 'username': 'kerbside',
    'password': env['OPENSTACK_PASSWORD'], 'project_name': 'service',
    'user_domain_id': 'default', 'project_domain_id': 'default',
    'verify': False, 'interface': 'public',
}
static = {
    'source': 'lab', 'type': 'static',
    'consoles': [{
        'uuid': '6f4e2c1a-0000-0000-0000-000000000001', 'name': 'lab-vm',
        'hypervisor': 'localhost', 'hypervisor_ip': '127.0.0.1',
        'insecure_port': 5910, 'secure_port': None,
        'ticket': env['STATIC_TICKET'],
    }],
}

files = {
    'common.json': {
        'kerbside_url': env['URL'],
        'kerbside_public_fqdn': env['FQDN'],
        'kerbside_auth_secret_seed': env['SEED'],
        'kerbside_sql_url': env['SQL_URL'],
        'kerbside_sources': [sf_source(
            'sf', 'http://localhost:13000', env['SYSTEM_KEY'], sf_ca)],
        'kerbside_reserved_ports': sf_reserved,
        'kerbside_hosts': ['localhost'],
        'kerbside_code_hash': 'code-hash-1',
        'kerbside_config_dir': env['CONF'],
        'kerbside_state_dir': env['STATE'],
        'kerbside_venv': env['VENV'],
        'kerbside_unit_dir': env['UNITS'],
        'kerbside_user': env['USER_NAME'],
        'kerbside_group': env['GROUP_NAME'],
        'kerbside_file_owner': env['USER_NAME'],
        'kerbside_file_group': env['GROUP_NAME'],
    },
    'multi.json': {
        'kerbside_sources': [
            sf_source('sf', 'http://localhost:13000', env['SYSTEM_KEY'],
                      sf_ca),
            ovirt, openstack, proxmox, static,
            dict(sf_source('sf2', 'https://sf2.example.com:13000',
                           env['SF2_KEY'], sf_ca),
                 synthesize_host_subject=True),
        ],
    },
    'no-sf.json': {
        'kerbside_url': '',
        'kerbside_sources': [ovirt, static],
    },
    # One source of a single type, to see which client libraries bootstrap
    # installs for it.
    'ovirt-only.json': {
        'kerbside_url': '',
        'kerbside_sources': [ovirt],
    },
    'openstack-only.json': {
        'kerbside_url': '',
        'kerbside_sources': [openstack],
    },
    'shakenfist.json': {
        'kerbside_sources': [sf_source(
            'sf', 'http://localhost:13000', env['SYSTEM_KEY'],
            env['FIXED_CA'])],
        'kerbside_reserved_ports': sf_reserved,
    },
}
# multi.json is this test's source-type coverage, and harness.sh calls it
# one source of every type. Hold it to that against the
# checker's own list rather than trusting the comment: the Proxmox type
# was added to the role with no source of that type here, and nothing
# noticed (#643).
checker = os.path.join(
    os.environ['REPO_ROOT'], 'ansible', 'roles', 'kerbside', 'files',
    'kerbside-check-sources.py')
spec = importlib.util.spec_from_file_location('check_sources', checker)
check_sources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_sources)
known = set(check_sources.TYPE_REQUIRED)
covered = {s['type'] for s in files['multi.json']['kerbside_sources']}
if covered != known:
    sys.exit('[ci-test-ansible-role] multi.json covers %s, but the role '
             'accepts %s; add a source of each missing type, with its own '
             'CA and its own invented secret'
             % (', '.join(sorted(covered)) or 'nothing',
                ', '.join(sorted(known))))
# The same list again, for the shell: case 7a enumerates the types too,
# and its own header comment claimed all of them while Proxmox had no
# case there either. One file, so neither site can drift alone.
with open(os.path.join(work, 'source-types'), 'w') as f:
    f.write(''.join('%s\n' % t for t in sorted(known)))

for name, content in files.items():
    path = os.path.join(work, 'common.json' if name == 'common.json'
                        else os.path.join('vars', name))
    with open(path, 'w') as f:
        json.dump(content, f, indent=2)
