"""Import a drained legacy registered guest-network snapshot into PostgreSQL."""

from contextlib import closing
from pathlib import Path

from .usage import FIELDS, ROLES, account, connect, protected


def _rows(db, statement):
    return [tuple(row) for row in db.execute(statement)]


def _snapshot_permissions(path, owner):
    with closing(connect(protected(path, owner, 0o644), readonly=True)) as db:
        db.execute('BEGIN')
        if _rows(db, 'SELECT id, value FROM version') != [(1, 'codi-network-permissions/1')]:
            raise ValueError('Unsupported legacy guest-network permissions')
        settings = _rows(db, 'SELECT role, window_seconds, service_bytes FROM settings')
        decisions = _rows(db, 'SELECT subject, enabled, ' + ', '.join(FIELDS) + ' FROM permissions')
    defaults, overrides = [], []
    for subject, enabled, *limits in decisions:
        if enabled not in (0, 1):
            raise ValueError('Invalid legacy guest-network decision')
        if subject in {'@' + role for role in ROLES}:
            defaults.append((subject[1:], bool(enabled), *limits))
        else:
            overrides.append((account(subject), bool(enabled), *limits))
    if set(row[0] for row in defaults) != set(ROLES) or set(row[0] for row in settings) != set(ROLES):
        raise ValueError('Both legacy guest-network role defaults are required')
    return settings, defaults, overrides


def _snapshot_usage(path, owner):
    path = protected(path, owner, 0o600)
    for suffix in ('-journal', '-wal', '-shm'):
        sidecar = Path(str(path) + suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError('Drain and close the legacy guest worker before migration')
    with closing(connect(path, readonly=True)) as db:
        db.execute('BEGIN')
        meta = _rows(db, 'SELECT id, version, role, high_water FROM meta')
        if len(meta) != 1 or meta[0][:3] != (1, 'codi-network-usage/1', 'registered'):
            raise ValueError('Unsupported legacy registered guest accounting')
        usage = _rows(db, 'SELECT subject, window, bytes, packets, updated, byte_tokens, packet_tokens FROM usage')
        wires = _rows(db, 'SELECT id, subject, deadline FROM wires')
        starts = _rows(db, 'SELECT id, subject, at FROM starts')
    service, windows, refills = [], [], []
    for subject, window, used, packets, updated, byte_tokens, packet_tokens in usage:
        if subject == '@service':
            service.append(('registered', window, used, packets, updated))
        else:
            who = account(subject)
            windows.append((who, window, used, packets))
            refills.append((who, updated, byte_tokens, packet_tokens))
    return ([('registered', meta[0][3])], service, windows, refills,
            [(wire, account(who), deadline) for wire, who, deadline in wires],
            [(wire, account(who), started) for wire, who, started in starts])


def migrate_registered_snapshot(db, permissions_path, usage_path, *, policy_owner=0, usage_owner):
    """Use the migration role and copies taken while both legacy callers are frozen."""
    rows_by_table = dict(zip(
        ('service_limit', 'role_allowance', 'account_override', 'service_clock', 'service_window',
         'account_window', 'account_speed', 'reservation', 'recent_start'),
        (*_snapshot_permissions(permissions_path, policy_owner), *_snapshot_usage(usage_path, usage_owner)),
        strict=True))
    with db.transaction(), db.cursor() as cursor:
        cursor.execute('LOCK TABLE webos_guest_network.service_limit IN ACCESS EXCLUSIVE MODE')
        if cursor.execute('SELECT EXISTS(SELECT FROM webos_guest_network.service_limit)').fetchone()[0]:
            raise ValueError('Guest-network migration already seeded')
        for table, rows in rows_by_table.items():
            if rows:
                parameters = ','.join(['%s'] * len(rows[0]))
                cursor.executemany(f'INSERT INTO webos_guest_network.{table} VALUES ({parameters})', rows)
    return {table: len(rows) for table, rows in rows_by_table.items()}
