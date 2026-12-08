# --- BEGIN COPYRIGHT BLOCK ---
# Copyright (C) 2026 Red Hat, Inc.
# All rights reserved.
#
# License: GPL (version 3 or any later version).
# See LICENSE for details.
# --- END COPYRIGHT BLOCK ---
#
from pathlib import Path
import re
import time

import pytest

from lib389._constants import DEFAULT_BENAME, DEFAULT_SUFFIX, REPLICA_RUV_UUID
from lib389.backend import Backend, DatabaseConfig
from lib389.idm.domain import Domain
from lib389.idm.organizationalunit import OrganizationalUnits
from lib389.idm.user import UserAccounts
from lib389.replica import Replicas, ReplicationManager
from lib389.tasks import DBCompactTask
from lib389.utils import get_default_db_lib
from test389.topologies import topology_m2


pytestmark = [pytest.mark.tier1,
              pytest.mark.skipif(get_default_db_lib() != 'mdb', reason='MDB compact-db')]


def _stored_maxcsn(inst, rid):
    # dbscan indents each physical LDIF line with a tab. Unfold long RUV
    # values before reading the active value from the RUV tombstone.
    dump = inst.dbscan(DEFAULT_BENAME.lower(), 'id2entry', stopping=False).decode()
    for record in re.split(r'(?m)^id [0-9]+$', dump.replace('\n\t ', '')):
        if REPLICA_RUV_UUID not in record:
            continue
        for line in record.splitlines():
            attr, _, value = line.strip().partition(': ')
            options = attr.lower().split(';')
            if (options[0] == 'nsds50ruv' and 'deleted' not in options and
                    'deletedattribute' not in options and value.startswith('{replica %s ' % rid)):
                csns = value.split('}', 1)[1].split()
                return csns[1] if csns else '00000000000000000000'
    pytest.fail('dbscan found no stored maximum for replica %s' % rid)


def _wait_for_checkpoint(inst, rid, csn):
    deadline = time.monotonic() + 60
    while True:
        stored = _stored_maxcsn(inst, rid)
        if stored >= csn:
            return
        if time.monotonic() >= deadline:
            pytest.fail(f'Stored RUV for replica {rid} is still {stored}, waiting for {csn}')
        time.sleep(0.5)


@pytest.fixture
def fragmented_suffix(topology_m2, request):
    a = topology_m2.ms['supplier1']
    suffix = 'dc=compact-local'
    backend = Backend(a).create(properties={'cn': 'compact-local', 'nsslapd-suffix': suffix})
    request.addfinalizer(backend.delete)
    root = Domain(a, suffix).create(properties={'dc': 'compact-local', 'description': 'keep'})
    units = OrganizationalUnits(a, suffix)
    payload = 'q' * 65536
    entries = [units.create(properties={'ou': str(n), 'description': payload}) for n in range(64)]
    for entry in entries:
        entry.delete()
    return root


@pytest.mark.parametrize('restart', [False, True])
def test_compact_preserves_backlog(topology_m2, fragmented_suffix, restart):
    """Incremental replication delivers the whole pending backlog after MDB compaction.

    :id: 076565f5-91c2-4fd0-beaa-5afc557ad620
    :parametrized: yes
    :setup: Two MDB suppliers with deferred RUV saves and free pages from a second suffix
    :steps:
        1. Pause A to B, then add and modify 32 users on A.
        2. Compare A's stored and live RUV, compact A, and optionally restart it.
        3. Resume A to B and write a new replication marker.
    :expectedresults:
        1. B has none of the new users.
        2. A installs a smaller file with an up-to-date checkpoint and retains the second suffix.
        3. B receives the marker and all 32 entries with their modified descriptions.
    """
    a, b = topology_m2.ms['supplier1'], topology_m2.ms['supplier2']
    assert DatabaseConfig(a).get_attr_val_int('nsslapd-backend-opt-level') == 1
    repl = ReplicationManager(DEFAULT_SUFFIX)
    agmt = repl.ensure_agreement(a, b)
    agmt.pause()
    try:
        replica = Replicas(a).get(DEFAULT_SUFFIX)
        rid = replica.get_rid()
        users = UserAccounts(a, DEFAULT_SUFFIX)
        peer = UserAccounts(b, DEFAULT_SUFFIX)
        start = 58000 if restart else 57000
        user_filter = '(uid=test_user_%d*)' % (start // 100)
        expected = {}
        for uid in range(start, start + 32):
            entry = users.create_test_user(uid=uid)
            value = 'queued-%d' % uid
            if uid == start + 31:
                # Let the periodic save include the last add. The final modify
                # then advances the live RUV at the start of a new interval.
                _wait_for_checkpoint(a, rid, replica.get_maxcsn(rid))
            entry.replace('description', value)
            expected[entry.dn.lower()] = value
        assert not peer.filter(user_filter)

        data = Path(a.dbdir) / 'data.mdb'
        before = data.stat()
        # LDAP returns the live RUV. dbscan reads the stored RUV tombstone.
        live = replica.get_maxcsn(rid)
        stored = _stored_maxcsn(a, rid)
        assert stored < live, 'Expected checkpoint lag (stored %s, live %s)' % (stored, live)
        task = DBCompactTask(a)
        task.create()
        task.wait(timeout=120)
        assert task.get_exit_code() == 0
        after = data.stat()
        assert after.st_ino != before.st_ino
        assert after.st_size < before.st_size
        assert _stored_maxcsn(a, rid) >= live
        if restart:
            a.restart()

        assert fragmented_suffix.get_attr_val_utf8('description') == 'keep'
        agmt.resume()
        repl.wait_for_replication(a, b)
        assert {entry.dn.lower(): entry.get_attr_val_utf8('description')
                for entry in peer.filter(user_filter)} == expected
    finally:
        agmt.resume()
