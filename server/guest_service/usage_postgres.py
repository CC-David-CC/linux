"""Local PostgreSQL bindings for the hosted, registered guest worker."""

from contextlib import closing
import math
import re
import secrets
from threading import Lock
import time

import psycopg
from psycopg import sql

from .authorization import NetworkDenied
from .usage import Allowance, account, number


def _connect(database, user, capability):
    if not all(re.fullmatch(r'[a-z][a-z0-9_]{0,62}', value) for value in (database, user)):
        raise ValueError('Explicit local guest-network database and login required')
    db = psycopg.connect(host='/var/run/postgresql', port=5432, dbname=database, user=user, autocommit=True,
                         connect_timeout=2, requirepeer='postgres', require_auth='none',
                         options='-c search_path=pg_catalog -c lock_timeout=1000 -c statement_timeout=1500')
    try:
        binding = db.execute("""
            SELECT inet_server_addr() IS NULL AND current_database() = %s AND current_user = %s
                AND NOT (r.rolsuper OR r.rolbypassrls OR pg_has_role(n.nspowner, 'MEMBER'))
                AND NOT has_table_privilege('webos_guest_network.account_override', 'SELECT,INSERT,UPDATE,DELETE')
                AND has_function_privilege('webos_guest_network.registered_policy(text)', 'EXECUTE') = %s
                AND has_function_privilege('webos_guest_network.worker_ready()', 'EXECUTE') = %s
                AND NOT has_function_privilege(
                    'webos_guest_network.set_registered_override(text,boolean,integer,integer,integer,integer,integer)',
                    'EXECUTE')
            FROM pg_roles r CROSS JOIN pg_namespace n
            WHERE r.rolname = session_user AND n.nspname = 'webos_guest_network'
        """, (database, user, capability == 'reader', capability == 'worker')).fetchone()
        if binding != (True,):
            raise NetworkDenied('Scoped PostgreSQL guest-network login required')
        return db
    except BaseException:
        db.close()
        raise


class PostgresPermissions:
    def __init__(self, database, user):
        self.database = database
        self.user = user

    def policy(self, role, subject):
        if role != 'registered':
            raise NetworkDenied('Fixed registered network role required')
        account(subject)
        try:
            with closing(_connect(self.database, self.user, 'reader')) as db:
                result = db.execute('SELECT * FROM webos_guest_network.registered_policy(%s)', (subject,)).fetchone()
        except psycopg.Error:
            raise NetworkDenied('Network permissions unavailable') from None
        if result is None:
            raise NetworkDenied('Network access is disabled for this account')
        _, byte_limit, byte_rate, packet_rate, concurrent, starts, seconds, cap = result
        return Allowance(byte_limit, byte_rate, packet_rate, concurrent, starts), seconds, cap


class PostgresUsageLedger:
    role = 'registered'
    clock = staticmethod(time.time)

    def __init__(self, database, user):
        self.database = database
        self.user = user
        self.lock = Lock()
        self.db = None
        if self._call('worker_ready') != (True,):
            self.close()
            raise NetworkDenied('Registered network accounting is unavailable')

    def close(self):
        with self.lock:
            if self.db is not None:
                self.db.close()
                self.db = None

    def _call(self, operation, *args):
        statement = sql.SQL('SELECT webos_guest_network.{}({})').format(
            sql.Identifier(operation), sql.SQL(',').join(sql.Placeholder() for _ in args))
        with self.lock:
            try:
                if self.db is None:
                    self.db = _connect(self.database, self.user, 'worker')
                return self.db.execute(statement, args).fetchone()
            except psycopg.Error as error:
                if error.sqlstate == 'WGN01':
                    raise NetworkDenied(error.diag.message_primary) from None
                # A lost result can follow a committed charge. Close the old
                # connection and let the wire fail without retrying its charge.
                if self.db is not None:
                    self.db.close()
                    self.db = None
                raise NetworkDenied('Durable network accounting unavailable') from None

    @staticmethod
    def _deadline(deadline):
        if type(deadline) not in (int, float) or not math.isfinite(deadline):
            raise NetworkDenied('Bounded network reservation deadline required')
        return deadline

    def reserve(self, subject, deadline):
        wire = secrets.token_urlsafe(32)
        self._call('reserve', wire, account(subject), self._deadline(deadline))
        return wire

    def renew(self, wire, deadline):
        self._call('renew', wire, self._deadline(deadline))

    def release(self, wire):
        self._call('release', wire)

    def charge(self, wire, size):
        self._call('charge', wire, number(size, 1, 16384))

    def charge_unattributed(self, size):
        self._call('charge_unattributed', number(size, 1, 16384))
