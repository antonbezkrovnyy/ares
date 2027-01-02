"""Owner/ingress SQLite sidecar lifecycle and closed control-crash diagnostics.

These synthetic tests require neither Rust, Temporal, Docker nor a model.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import Mock, patch

from ares_core import runtime_stand as owner, stand_control as control
from ares_core import sqlite_file_identity


class OwnerConcurrencyTests(TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(TemporaryDirectory()))
        for name in owner._FILES[:-1]:
            path=self.root/name
            path.touch(mode=0o600)
        self.db=self.root/'runtime.db'

    def close_between(self, *, after_stat):
        wal=Path(str(self.db)+'-wal')
        ready,release,finished=Event(),Event(),Event()
        def keeper():
            c=sqlite3.connect(self.db)
            try:
                self.assertEqual(c.execute('PRAGMA journal_mode=WAL').fetchone()[0],'wal')
                c.execute('CREATE TABLE fixture(value INTEGER)')
                c.execute('INSERT INTO fixture VALUES(1)');c.commit()
                ready.set()
                if not release.wait(5):raise AssertionError('owner did not inspect sidecar')
            finally:
                c.close();finished.set()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(keeper)
            try:
                self.assertTrue(ready.wait(5))
                self.assertTrue(wal.exists())
                real_lstat=os.lstat;triggered=[]
                def inspecting(path, *args, **kw):
                    if Path(path)==wal and not triggered:
                        # Both sides of the actual lstat instant are safe:
                        # before -> absent optional sidecar; after -> valid
                        # immutable metadata sample of the old sidecar.
                        st=real_lstat(path,*args,**kw) if after_stat else None
                        release.set();self.assertTrue(finished.wait(5))
                        self.assertFalse(wal.exists());triggered.append(True)
                        if after_stat:
                            self.assertEqual(st.st_nlink,1);return st
                    return real_lstat(path,*args,**kw)
                # No extra Python open/close of live SQLite files is allowed.
                # SQLite's own C-level connection close is unaffected.
                with patch.object(sqlite_file_identity.os,'lstat',side_effect=inspecting),patch.object(owner,'_owned_file',side_effect=AssertionError('unexpected descriptor open')),patch.object(owner.os,'open',side_effect=AssertionError('unexpected descriptor open')):
                    owner._check_db_files(self.root)
                self.assertTrue(triggered)
            finally:release.set()
            future.result(timeout=5)
        self.assertFalse(wal.exists())

    def test_legitimate_last_close_before_optional_wal_lstat(self):
        self.close_between(after_stat=False)

    def test_legitimate_last_close_after_optional_wal_lstat(self):
        self.close_between(after_stat=True)

    def test_unsafe_sidecar_and_missing_primary_fail_closed(self):
        side=Path(str(self.db)+'-wal')
        side.symlink_to(self.root/'does-not-exist')
        with self.assertRaisesRegex(owner.StandError,"stand.private_file_required"):owner._check_db_files(self.root)
        side.unlink()
        os.link(self.db,side)
        with self.assertRaisesRegex(owner.StandError,'stand.private_file_required'):
            owner._check_db_files(self.root)
        side.unlink()
        side.touch();side.chmod(0o644)
        with self.assertRaisesRegex(owner.StandError,'stand.private_file_required'):
            owner._check_db_files(self.root)
        side.unlink();self.db.unlink()
        with self.assertRaises(FileNotFoundError):owner._check_db_files(self.root)

    def test_real_sqlite_busy_is_owner_retry_and_nonsqlite_fault_is_closed(self):
        c=self.enterContext(closing(sqlite3.connect(self.db,isolation_level=None)))
        other=self.enterContext(closing(sqlite3.connect(self.db,isolation_level=None,timeout=.01)))
        c.execute('BEGIN IMMEDIATE')
        with self.assertRaises(sqlite3.OperationalError) as busy:other.execute('BEGIN IMMEDIATE')
        c.rollback()
        with patch.object(control.RuntimeStand,'open',side_effect=busy.exception):
            with self.assertRaisesRegex(owner.StandError,'^stand.busy$'):
                control._poll(self.root,None,{},control.PollLimits(1,1),None,None,{},None)
        with patch.object(control.RuntimeStand,'open',side_effect=sqlite3.OperationalError('private synthetic marker')):
            with self.assertRaises(control.StandControlPollError) as failed:
                control._poll(self.root,None,{},control.PollLimits(1,1),None,None,{},None)
        self.assertEqual((failed.exception.phase,failed.exception.error_class),('open','OperationalError'))
        self.assertNotIn('private synthetic marker',str(failed.exception))
        self.assertIsNone(failed.exception.__cause__)

    def test_control_bind_failure_reports_closed_phase_and_no_payload(self):
        stand=Mock()
        def fail(_):raise ValueError('private synthetic marker')
        with patch.object(control.RuntimeStand,'open',return_value=nullcontext(stand)):
            with self.assertRaises(control.StandControlPollError) as failed:
                control._poll(self.root,None,{},control.PollLimits(1,1),None,None,{},fail)
        self.assertEqual((failed.exception.phase,failed.exception.error_class),('bind','ValueError'))
        self.assertNotIn('private synthetic marker',str(failed.exception))
        stand.recover_initial.assert_not_called()
