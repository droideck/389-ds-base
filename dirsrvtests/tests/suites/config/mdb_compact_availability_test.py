# --- BEGIN COPYRIGHT BLOCK ---
# Copyright (C) 2026 Red Hat, Inc.
# All rights reserved.
#
# License: GPL (version 3 or any later version).
# See LICENSE for details.
# --- END COPYRIGHT BLOCK ---
#
from pathlib import Path
import subprocess
import time

import ldap
import pytest
from ldap.controls.sss import SSSRequestControl
from ldap.controls.vlv import VLVRequestControl

from lib389._constants import DEFAULT_BENAME, DEFAULT_SUFFIX
from lib389.backend import Backends
from lib389.idm.organizationalunit import OrganizationalUnits
from lib389.index import VLVSearch
from lib389.properties import TASK_WAIT
from lib389.tasks import DBCompactTask, Tasks
from lib389.utils import get_default_db_lib
from test389.topologies import topology_st


pytestmark = [pytest.mark.tier1,
              pytest.mark.skipif(get_default_db_lib() != 'mdb', reason='MDB compact copy')]


def _start_copy(inst):
    stage = Path(inst.dbdir) / '.compact-db' / 'data.mdb'
    task = DBCompactTask(inst)
    task.create()
    # LMDB writes the first pages only after it has taken the copy snapshot.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            if stage.stat().st_size:
                return task
        except FileNotFoundError:
            pass
        time.sleep(0.001)
    pytest.fail('Did not observe pages in the staging file')


def _read_vlv(inst, filterstr):
    controls = [SSSRequestControl(criticality=True, ordering_rules=['ou']),
                VLVRequestControl(criticality=True, before_count=1, after_count=1,
                                  offset=2, content_count=0, greater_than_or_equal=None,
                                  context_id=None)]
    rows = inst.search_ext_s(DEFAULT_SUFFIX, ldap.SCOPE_ONELEVEL, filterstr, ['ou'],
                             serverctrls=controls, timeout=15, escapehatch='i am sure')
    assert [row.getValue('ou') for row in rows] == [
        b'compact-live-000', b'compact-live-001', b'compact-live-002']


def _cache_entries(monitor):
    stats = monitor.get_status()
    for attr, names in stats.items():
        if attr.startswith('dbiname-') and names[0].endswith('/~recno-cache/vlv#compactsort.db'):
            return int(stats['dbientries-' + attr.split('-')[1]][0])
    return None


def _check_cold_vlv_during_copy(inst, units):
    backend = Backends(inst).get(DEFAULT_BENAME)
    filterstr = '(ou=compact-live-*)'
    vlv = VLVSearch(inst).create(basedn=backend.dn, properties={
        'cn': 'compactList', 'vlvbase': DEFAULT_SUFFIX, 'vlvscope': str(ldap.SCOPE_ONELEVEL),
        'vlvfilter': filterstr})
    vlv.add_sort('compactSort', 'ou')
    assert Tasks(inst).reindex(suffix=DEFAULT_SUFFIX, attrname='compactSort',
                               args={TASK_WAIT: True}, vlv=True) == 0
    monitor = backend.get_monitor()
    # A search can return the same sorted rows by falling back to a sort
    # until the server rechecks the VLV index, up to a minute after reindex.
    deadline = time.monotonic() + 90
    while True:
        _read_vlv(inst, filterstr)
        warm_count = _cache_entries(monitor)
        if warm_count:
            break
        if time.monotonic() >= deadline:
            pytest.fail('VLV search did not populate the record-number cache after reindex')
        time.sleep(2)
    # Adding an indexed entry removes the cache's "OK" key. The next VLV
    # search holds its read transaction while its worker rebuilds the cache.
    units.create(properties={'ou': 'compact-live-zzz'})
    assert _cache_entries(monitor) == warm_count - 1

    data = Path(inst.dbdir) / 'data.mdb'
    original = data.stat().st_ino
    task = _start_copy(inst)
    _read_vlv(inst, filterstr)
    task.wait(timeout=30)
    assert task.get_exit_code() == ldap.BUSY.errnum
    assert data.stat().st_ino == original
    assert _cache_entries(monitor) == warm_count
    retry = DBCompactTask(inst)
    retry.create()
    retry.wait(timeout=120)
    assert retry.get_exit_code() == 0
    assert data.stat().st_ino != original
    assert _cache_entries(monitor) == warm_count


def test_reads_during_mdb_compact(topology_st):
    """Reads complete while MDB compact-db returns retryable errors to writers.

    :id: 245733bb-8067-4a7a-b256-8ebfbc6a91ef
    :setup: Standalone MDB instance
    :steps:
        1. Create a local marker and enough live data to keep the copy in progress.
        2. Modify the marker, start compaction and attempt another write during the copy.
        3. Read the marker between two refused writes, then retry after task completion.
        4. Repeat compaction and issue a cold indexed VLV search after the copy snapshot.
        5. Retry compaction with the populated VLV cache.
    :expectedresults:
        1. The marker and data are available.
        2. The last write before compaction succeeds and the write during the copy returns LDAP_BUSY.
        3. The read returns the last acknowledged value and the retried write succeeds.
        4. The search returns the sorted window and its cache commit prevents file replacement.
        5. The retry installs a new file containing the populated cache.
    """
    inst = topology_st.standalone
    units = OrganizationalUnits(inst, DEFAULT_SUFFIX)
    marker = units.create(properties={'ou': 'compact-probe', 'description': '0'})
    live = 'a' * (512 * 1024)
    for n in range(128):
        units.create(properties={'ou': f'compact-live-{n:03d}', 'description': live})

    marker.replace('description', 'acknowledged')
    task = _start_copy(inst)
    with pytest.raises(ldap.BUSY):
        marker.replace('description', 'retry')
    assert marker.get_attr_val_utf8('description') == 'acknowledged'
    with pytest.raises(ldap.BUSY):
        marker.replace('description', 'retry')
    task.wait(timeout=120)
    assert task.get_exit_code() == 0
    marker.replace('description', 'retry')
    assert marker.get_attr_val_utf8('description') == 'retry'

    _check_cold_vlv_during_copy(inst, units)


@pytest.mark.parametrize('with_acl', ['data.mdb', 'lock.mdb'])
def test_mdb_compact_preserves_access_acls(topology_st, with_acl):
    """Compaction preserves the access ACL of each replaced MDB file.

    :id: 5a13622f-a84a-42b2-8b82-32237647b02a
    :parametrized: yes
    :setup: Standalone MDB instance on a filesystem supporting POSIX ACLs
    :steps:
        1. Grant a named user read access on one file and clear the other's access ACL.
        2. Set a different default ACL on the directory and compact the database.
    :expectedresults:
        1. The named user can read the file while its owning group has no access.
        2. Both inodes are replaced with exactly their original permissions and ACLs.
    """
    inst = topology_st.standalone
    home = Path(inst.dbdir)
    files = [home / 'data.mdb', home / 'lock.mdb']
    getfacl = ['getfacl', '--absolute-names', '--numeric']
    original = subprocess.check_output(getfacl + [home] + files)
    try:
        subprocess.run(['setfacl', '-b'] + files, check=True)
        subprocess.run(['setfacl', '-m', 'u:65534:r--,g::---', home / with_acl], check=True)
        subprocess.run(['setfacl', '-d', '-m', 'u:65533:r--', home], check=True)
        expected = subprocess.check_output(getfacl + files)
        inodes = [path.stat().st_ino for path in files]

        task = DBCompactTask(inst)
        task.create()
        task.wait(timeout=120)
        assert task.get_exit_code() == 0
        assert all(path.stat().st_ino != inode for path, inode in zip(files, inodes))
        assert subprocess.check_output(getfacl + files) == expected
    finally:
        subprocess.run(['setfacl', '--restore=-'], input=original, check=True)
