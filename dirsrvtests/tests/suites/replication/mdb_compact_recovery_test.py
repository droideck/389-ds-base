# --- BEGIN COPYRIGHT BLOCK ---
# Copyright (C) 2026 Red Hat, Inc.
# All rights reserved.
#
# License: GPL (version 3 or any later version).
# See LICENSE for details.
# --- END COPYRIGHT BLOCK ---
#
import errno
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

import ldap
import pytest

from lib389._constants import DEFAULT_SUFFIX
from lib389.backend import Backend
from lib389.idm.domain import Domain
from lib389.idm.user import UserAccounts
from lib389.replica import Replicas, ReplicationManager
from lib389.tasks import DBCompactTask
from lib389.utils import get_default_db_lib
from test389.topologies import topology_m2


pytestmark = [pytest.mark.tier1,
              pytest.mark.skipif(get_default_db_lib() != 'mdb', reason='MDB switch recovery')]


def _queue_change(topology, request, uid, value):
    a, b = topology.ms['supplier1'], topology.ms['supplier2']
    repl = ReplicationManager(DEFAULT_SUFFIX)
    agmt = repl.ensure_agreement(a, b)
    agmt.pause()

    def resume():
        a.start()
        agmt.resume()

    request.addfinalizer(resume)
    entry = UserAccounts(a, DEFAULT_SUFFIX).create_test_user(uid=uid)
    entry.replace('description', value)
    peers = UserAccounts(b, DEFAULT_SUFFIX)
    assert not peers.filter(f'(uidNumber={uid})')

    def check_delivery():
        agmt.resume()
        repl.wait_for_replication(a, b)
        assert peers.get(dn=entry.dn).get_attr_val_utf8('description') == value

    return a, check_delivery


@pytest.mark.parametrize('phase,uid', [
    ('copy', 63001),
    ('data-installed', 63002),
    ('both-installed', 63003),
    ('committed', 63004),
])
def test_interrupted_compact_switch(topology_m2, request, phase, uid):
    """Startup selects the correct data and lock files and retains the supplier's backlog.

    :id: 07f59c9a-729d-4798-a0aa-652ca1cfa758
    :parametrized: yes
    :setup: Two MDB suppliers
    :steps:
        1. Pause replication and queue an add and modify on A.
        2. Keep hard links to A's original files and run the compaction task.
        3. With A stopped, reconstruct the file layout at the chosen interruption point.
        4. Start A and resume replication to B.
    :expectedresults:
        1. B lacks the queued entry.
        2. The task installs a distinct data and lock file pair.
        3. The staged and original files represent the same acknowledged changes.
        4. A recovers the expected inode pair, removes the journal and sends both changes to B.
    """
    a, check_delivery = _queue_change(topology_m2, request, uid, phase)
    home = Path(a.dbdir)
    names = ('data.mdb', 'lock.mdb')
    a.stop()
    # Keep the actual outgoing pair. Hard links track writes made by
    # the checkpoint preceding the switch, including changelog records.
    with TemporaryDirectory(dir=home) as keep_dir:
        keep = Path(keep_dir)
        for name in names:
            os.link(home / name, keep / name)
        a.start()
        task = DBCompactTask(a)
        task.create()
        task.wait(timeout=120)
        assert task.get_exit_code() == 0
        a.stop()
        original = [(keep / name).stat().st_ino for name in names]
        compact = [(home / name).stat().st_ino for name in names]
        assert all(old != new for old, new in zip(original, compact))

        journal = home / ('.compact-db.committed' if phase == 'committed' else '.compact-db')
        journal.mkdir(mode=0o700)
        owner = home.stat()
        os.chown(journal, owner.st_uid, owner.st_gid)
        for name, backup in zip(names, ('original-data', 'original-lock')):
            if phase != 'copy':
                os.link(keep / name, journal / backup)
            if phase == 'copy' or (phase == 'data-installed' and name == 'lock.mdb'):
                (home / name).rename(journal / name)
                os.link(keep / name, home / name)
        if phase == 'copy':
            # The stage has a partial compact copy and no open environment yet.
            (journal / 'lock.mdb').unlink()
            os.truncate(journal / 'data.mdb', 4096)

        a.start()
        expected = compact if phase == 'committed' else original
        assert [(home / name).stat().st_ino for name in names] == expected
        assert not journal.exists()
    check_delivery()


def test_compact_failure_preserves_backlog(topology_m2, request):
    """A failed staged open leaves the live database and incremental replay usable.

    :id: 7ce70b37-8503-4ff0-85cb-d2b9ca22ac74
    :setup: Two MDB suppliers
    :steps:
        1. Pause the agreement and commit an add and modify on A.
        2. Make the staged copy inherit read-only permissions and run compact-db.
        3. Restore permissions and resume replication.
    :expectedresults:
        1. B lacks the entry.
        2. Compaction reports EACCES, retains the original inodes and cleans up staging.
        3. B receives the modified entry without a restart of A.
    """
    a, check_delivery = _queue_change(topology_m2, request, 63101, 'queued modification')
    status = Path(f'/proc/{a.get_pid()}/status').read_text().splitlines()
    caps = next(line.split()[1] for line in status if line.startswith('CapEff:'))
    if int(caps, 16) & (1 << 1):
        pytest.skip('The server can override file write permissions')
    home = Path(a.dbdir)
    pair = [home / 'data.mdb', home / 'lock.mdb']
    before = [path.stat().st_ino for path in pair]
    mode = stat.S_IMODE(pair[0].stat().st_mode)
    try:
        # The running server keeps its writable fd. A fresh open of the
        # staged copy must honour the permissions copied from the source.
        pair[0].chmod(mode & ~0o222)
        task = DBCompactTask(a)
        task.create()
        task.wait(timeout=120)
        assert task.get_exit_code() == errno.EACCES
        assert [path.stat().st_ino for path in pair] == before
        assert not (home / '.compact-db').exists()
        assert not (home / '.compact-db.committed').exists()
    finally:
        pair[0].chmod(mode)
    check_delivery()


def test_failed_replica_checkpoint_preserves_backlog(topology_m2, request):
    """A failed checkpoint on a second suffix preserves the first supplier's backlog.

    :id: 76a045ad-095c-4062-a2b8-466c587034d3
    :setup: Two MDB suppliers
    :steps:
        1. Pause A to B and queue an add and modify on A.
        2. Configure a second replicated suffix on A, disable its mapping and compact.
        3. Resume replication on the first suffix while the second mapping is still disabled.
    :expectedresults:
        1. B lacks the queued entry.
        2. The checkpoint on the second suffix fails and A keeps both original files.
        3. B receives the queued entry with its modified description.
    """
    a, check_delivery = _queue_change(topology_m2, request, 63102, 'queued before checkpoint')
    suffix = 'dc=compact-checkpoint'
    backend = Backend(a).create(properties={'cn': 'compact-checkpoint', 'nsslapd-suffix': suffix})
    request.addfinalizer(backend.delete)
    Domain(a, suffix).create(properties={'dc': 'compact-checkpoint'})
    ReplicationManager(suffix).create_first_supplier(a)
    request.addfinalizer(Replicas(a).get(suffix).delete)

    pair = [Path(a.dbdir) / name for name in ('data.mdb', 'lock.mdb')]
    before = [path.stat().st_ino for path in pair]
    backend.disable()
    try:
        task = DBCompactTask(a)
        task.create()
        task.wait(timeout=120)
        assert task.get_exit_code() == ldap.OPERATIONS_ERROR.errnum
        assert a.searchErrorsLog(f'replica_checkpoint_ruv - Failed to save RUV for {suffix}')
        assert [path.stat().st_ino for path in pair] == before
        check_delivery()
    finally:
        backend.enable()
