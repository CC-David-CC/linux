#!/usr/bin/env python3
"""Exercise the actual PostgreSQL authorization and accounting functions."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import psycopg
from psycopg import sql

from guest_service.authorization import NetworkDenied
from guest_service.usage import Allowance, Permissions, UsageLedger, initialize_permissions, initialize_usage, set_permission
from guest_service.usage_migration import migrate_registered_snapshot
from guest_service.usage_postgres import PostgresPermissions, PostgresUsageLedger


DATABASE = os.environ['WEBOS_TEST_GUEST_DATABASE']
A = 'user:9f810000-0000-4000-8000-000000000001'
B = 'user:9f810000-0000-4000-8000-000000000002'
MISSING = 'user:9f810000-0000-4000-8000-000000000003'


def connect(role=None):
    db = psycopg.connect(dbname=DATABASE, autocommit=True)
    if role is not None:
        db.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(
            sql.Identifier(os.environ[f'WEBOS_TEST_GUEST_{role.upper()}'])))
    return db


def query_role(role, statement, args=()):
    with closing(connect(role)) as db:
        result = db.execute(statement, args)
        return result.fetchall() if result.description is not None else None


def worker(command, args=()):
    statement = sql.SQL('SELECT webos_guest_network.{}({})').format(
        sql.Identifier(command), sql.SQL(',').join(sql.Placeholder() for _ in args))
    return query_role('worker', statement, args)


def reserve(subject=A, window=25):
    wire = secrets.token_urlsafe(32)
    worker('reserve', (wire, subject, time.time() + window))
    return wire


def clear_guest_facts(db):
    db.execute("""
        TRUNCATE webos_guest_network.service_limit, webos_guest_network.role_allowance,
            webos_guest_network.account_override, webos_guest_network.service_clock,
            webos_guest_network.service_window, webos_guest_network.account_window,
            webos_guest_network.account_speed, webos_guest_network.reservation,
            webos_guest_network.recent_start
    """)


class PostgresUsageChecks(unittest.TestCase):
    def setUp(self):
        if not DATABASE.startswith('webos_qa_guest_network'):
            raise ValueError('Use a dedicated guest-network rehearsal database')
        self.db = connect()
        self.addCleanup(self.db.close)
        clear_guest_facts(self.db)
        self.db.execute("""
            INSERT INTO webos_guest_network.service_limit VALUES
                ('registered', 86400, 201326592), ('anonymous', 86400, 67108864);
            INSERT INTO webos_guest_network.role_allowance VALUES
                ('registered', true, 67108864, 262144, 200, 4, 20),
                ('anonymous', true, 67108864, 262144, 200, 4, 20);
            INSERT INTO webos_guest_network.service_clock VALUES ('registered', 0)
        """)
        self.db.execute('INSERT INTO webos_identity.subject VALUES (%s), (%s) ON CONFLICT DO NOTHING', (A, B))

    def override(self, who=A, enabled=True, *, count=4, starts=20, amount=67108864, rate=262144, packets=200):
        query_role('operator', 'SELECT webos_guest_network.set_registered_override(%s,%s,%s,%s,%s,%s,%s)',
                   (who, enabled, amount, rate, packets, count, starts))

    def denied(self, action, details=None):
        with self.assertRaises(psycopg.Error) as rejected:
            action()
        self.assertEqual(rejected.exception.sqlstate, 'WGN01')
        if details is not None:
            self.assertIn(details, rejected.exception.diag.message_primary)

    def test_role_permissions_and_raw_table_denial(self):
        self.assertEqual(worker('worker_ready'), [(True,)])
        for role in ('reader', 'worker', 'operator'):
            self.assertEqual(query_role(role, """
                SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = CURRENT_USER
            """), [(False, False)])
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                query_role(role, 'SELECT * FROM webos_guest_network.account_override')
        for role, statement in (
            ('reader', 'SELECT webos_guest_network.charge_unattributed(1)'),
            ('reader', 'SELECT webos_guest_network.effective_policy(NULL)'),
            ('operator', 'SELECT webos_guest_network.worker_ready()'),
            ('worker', 'SELECT webos_guest_network.registered_policy(NULL)'),
            ('worker', f"SELECT webos_guest_network.set_registered_override('{A}', false, 1, 1, 1, 1, 1)"),
        ):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                query_role(role, statement)
        self.assertEqual(self.db.execute("""
            SELECT count(*) FROM pg_class
            WHERE relnamespace = 'webos_guest_network'::regnamespace AND relrowsecurity
        """).fetchone(), (9,))

    def test_default_deny_override_and_immutable_scope(self):
        def policy(subject):
            return query_role('reader', 'SELECT * FROM webos_guest_network.registered_policy(%s)', (subject,))
        self.assertEqual(policy(A), [(True, 67108864, 262144, 200, 4, 20, 86400, 201326592)])
        self.override(amount=125, rate=67, packets=3, count=2, starts=5)
        self.assertEqual(policy(A), [(True, 125, 67, 3, 2, 5, 86400, 201326592)])
        self.override(enabled=False)
        for who in (A, MISSING, '@anonymous', A.upper(), None):
            self.assertEqual(policy(who), [])
            self.denied(lambda: reserve(who))
        self.assertTrue(policy(B))
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            self.override(MISSING)
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.override(amount=0)
        reserve(B)

    def test_durable_and_atomic_caps_and_restart(self):
        self.db.execute("UPDATE webos_guest_network.service_limit SET service_bytes = 130 WHERE role = 'registered'")
        self.override(amount=100)
        first = reserve()
        worker('charge_unattributed', (7,))
        worker('charge', (first, 60))
        self.denied(lambda: worker('charge', (first, 41)), 'byte allowance')
        worker('charge', (first, 40))
        worker('release', (first,))
        restarted = reserve()
        self.denied(lambda: worker('charge', (restarted, 1)), 'byte allowance')
        other = reserve(B)
        worker('charge', (other, 23))
        self.denied(lambda: worker('charge', (other, 1)), 'service allowance')
        self.assertEqual(self.db.execute("""
            SELECT subject, used_bytes, packets FROM webos_guest_network.account_window ORDER BY subject
        """).fetchall(), [(A, 100, 2), (B, 23, 1)])
        self.assertEqual(self.db.execute("""
            SELECT used_bytes, packets FROM webos_guest_network.service_window
        """).fetchone(), (130, 4))

    def test_revocation_and_release_keep_start_history(self):
        self.override(count=1, starts=1)
        wire = reserve()
        worker('charge', (wire, 12))
        worker('renew', (wire, time.time() + 25))
        self.override(enabled=False)
        self.denied(lambda: worker('renew', (wire, time.time() + 25)), 'disabled')
        self.denied(lambda: worker('charge', (wire, 1)), 'disabled')
        worker('release', (wire,))
        self.override(count=1, starts=1)
        self.denied(reserve, 'start allowance')
        self.db.execute('UPDATE webos_guest_network.recent_start SET started = started - 61')
        self.assertNotEqual(reserve(), wire)
        self.assertEqual(self.db.execute('SELECT wire FROM webos_guest_network.recent_start').rowcount, 1)
        self.assertEqual(self.db.execute('SELECT used_bytes FROM webos_guest_network.account_window').fetchone(), (12,))

    def test_expired_wire_and_bounds(self):
        wire = reserve()
        self.db.execute('UPDATE webos_guest_network.reservation SET deadline = deadline - 30')
        self.denied(lambda: worker('charge', (wire, 1)), 'expired')
        self.denied(lambda: worker('renew', (wire, time.time() + 25)), 'expired')
        self.denied(lambda: reserve(window=40), 'deadline')
        self.denied(lambda: worker('charge_unattributed', (16385,)), 'size')
        next_wire = reserve()
        self.assertEqual(self.db.execute('SELECT wire FROM webos_guest_network.reservation').fetchall(), [(next_wire,)])
        self.assertEqual(self.db.execute('SELECT wire FROM webos_guest_network.recent_start').rowcount, 2)

    def test_concurrent_admissions_and_charges(self):
        self.override(count=2, amount=1000)

        def attempt(operation):
            try:
                return operation()
            except psycopg.Error as stopped:
                if stopped.sqlstate != 'WGN01':
                    raise
                return None

        with ThreadPoolExecutor(max_workers=12) as pool:
            wires = [wire for wire in pool.map(lambda _: attempt(reserve), range(8)) if wire]
            self.assertEqual(len(wires), 2)
            accepted = list(pool.map(lambda i: attempt(lambda: worker('charge', (wires[i % 2], 100))), range(12)))
            self.assertEqual(sum(result is not None for result in accepted), 10)
        self.assertEqual(self.db.execute('SELECT used_bytes FROM webos_guest_network.service_window').fetchone(), (1000,))
        self.assertEqual(self.db.execute('SELECT used_bytes FROM webos_guest_network.account_window').fetchone(), (1000,))

    def test_fractional_tokens_window_and_high_water(self):
        self.override(rate=100, packets=1)
        wire = reserve()
        high_water = time.time() + 5
        self.db.execute('UPDATE webos_guest_network.service_clock SET high_water = %s', (high_water,))
        self.db.execute("""
            UPDATE webos_guest_network.account_speed
            SET updated = %s, byte_tokens = 20.25, packet_tokens = 0.5
        """, (high_water - 0.5,))
        self.db.execute('UPDATE webos_guest_network.account_window SET window_number = window_number - 1, used_bytes = 900')
        self.db.execute('UPDATE webos_guest_network.service_window SET window_number = window_number - 1, used_bytes = 900')
        self.denied(lambda: worker('charge', (wire, 71)), 'speed allowance')
        worker('charge', (wire, 70))
        self.assertEqual(self.db.execute('SELECT high_water FROM webos_guest_network.service_clock').fetchone(), (high_water,))
        self.assertEqual(self.db.execute('SELECT byte_tokens, packet_tokens FROM webos_guest_network.account_speed').fetchone(),
                         (0.25, 0.0))
        self.assertEqual(self.db.execute('SELECT used_bytes FROM webos_guest_network.account_window').fetchone(), (70,))
        self.denied(lambda: worker('charge', (wire, 1)), 'speed allowance')

    def test_frozen_sqlite_snapshot_reconstructs_nonempty_relations(self):
        clear_guest_facts(self.db)
        with tempfile.TemporaryDirectory(prefix='.guest-snapshot-', dir=Path.home()) as folder:
            policy_path = Path(folder) / 'permissions.sqlite'
            usage_path = Path(folder) / 'usage.sqlite'
            owner = os.getuid()
            initialize_permissions(policy_path, owner_uid=owner)
            initialize_usage(usage_path, 'registered')
            set_permission(policy_path, A, enabled=True, allowance=Allowance(bytes_per_second=67), owner_uid=owner)
            set_permission(policy_path, B, enabled=False, owner_uid=owner)
            now = 1000.25
            usage = UsageLedger(usage_path, 'registered', Permissions(policy_path, owner_uid=owner),
                                clock=lambda: now)
            wire = usage.reserve(A, now + 30)
            released = usage.reserve(A, now + 30)
            usage.charge(wire, 20)
            now += 0.125
            usage.charge(wire, 9)
            usage.release(released)
            usage.charge_unattributed(3)

            with closing(connect('migrator')) as migrator:
                counts = migrate_registered_snapshot(migrator, policy_path, usage_path,
                                                     policy_owner=owner, usage_owner=owner)
                self.assertEqual(counts, dict(zip(
                    ('service_limit', 'role_allowance', 'account_override', 'service_clock', 'service_window',
                     'account_window', 'account_speed', 'reservation', 'recent_start'),
                    (2, 2, 2, 1, 1, 1, 1, 1, 2), strict=True)))
                with self.assertRaisesRegex(ValueError, 'already seeded'):
                    migrate_registered_snapshot(migrator, policy_path, usage_path,
                                                policy_owner=owner, usage_owner=owner)

            with closing(sqlite3.connect(usage_path.as_uri() + '?mode=ro', uri=True)) as legacy:
                for statement, revised in (
                    ("SELECT window,bytes,packets,updated FROM usage WHERE subject='@service'",
                     'SELECT window_number,used_bytes,packets,updated FROM webos_guest_network.service_window'),
                    ("SELECT * FROM usage WHERE subject!='@service'",
                     'SELECT subject,window_number,used_bytes,packets,updated,byte_tokens,packet_tokens '
                     'FROM webos_guest_network.account_window JOIN webos_guest_network.account_speed USING(subject)'),
                    ('SELECT high_water FROM meta', 'SELECT high_water FROM webos_guest_network.service_clock'),
                    ('SELECT * FROM wires ORDER BY id', 'SELECT * FROM webos_guest_network.reservation ORDER BY wire'),
                    ('SELECT * FROM starts ORDER BY id', 'SELECT * FROM webos_guest_network.recent_start ORDER BY wire'),
                ):
                    self.assertEqual(self.db.execute(revised).fetchall(), legacy.execute(statement).fetchall())

    def test_runtime_bindings_use_scoped_connections_and_fail_closed(self):
        reader = os.environ['WEBOS_TEST_GUEST_READER']
        worker_name = os.environ['WEBOS_TEST_GUEST_WORKER']
        permitted = PostgresPermissions(DATABASE, reader)
        with patch('guest_service.usage_postgres.psycopg.connect', return_value=connect('reader')) as connection:
            self.assertEqual(permitted.policy('registered', A), (Allowance(), 86400, 201326592))
        self.assertEqual(connection.call_args.kwargs['requirepeer'], 'postgres')
        self.assertEqual(connection.call_args.kwargs['require_auth'], 'none')
        self.assertEqual(connection.call_args.kwargs['host'], '/var/run/postgresql')
        self.override(enabled=False)
        with patch('guest_service.usage_postgres.psycopg.connect', return_value=connect('reader')):
            with self.assertRaisesRegex(NetworkDenied, 'disabled'):
                permitted.policy('registered', A)

        self.override(enabled=True)
        with patch('guest_service.usage_postgres.psycopg.connect', return_value=connect('worker')):
            runtime = PostgresUsageLedger(DATABASE, worker_name)
        self.addCleanup(runtime.close)
        wire = runtime.reserve(A, time.time() + 25)
        runtime.charge(wire, 23)
        closed = runtime.db
        closed.close()
        with self.assertRaisesRegex(NetworkDenied, 'accounting unavailable'):
            runtime.charge(wire, 1)
        self.assertIsNone(runtime.db)
        with patch('guest_service.usage_postgres.psycopg.connect', return_value=connect('worker')):
            runtime.renew(wire, time.time() + 25)
        runtime.release(wire)
        self.assertEqual(self.db.execute('SELECT used_bytes FROM webos_guest_network.account_window').fetchone(), (23,))
        with patch('guest_service.usage_postgres.psycopg.connect', return_value=connect('operator')):
            with self.assertRaisesRegex(NetworkDenied, '[Ss]coped'):
                PostgresPermissions(DATABASE, os.environ['WEBOS_TEST_GUEST_OPERATOR']).policy('registered', A)


if __name__ == '__main__':
    unittest.main(verbosity=2)
