
import io,json,sqlite3,unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from ares_core import stand_live_service as live
class LiveOperationsTests(unittest.TestCase):
    def test_closed_event_and_fatal_classification(self):
        with patch.object(live,'now',return_value=10),redirect_stdout(io.StringIO()) as f:
            live._event('failed_closed',phase='candidate_read',category=live._failure_category(ValueError('RAW_SECRET')))
        self.assertEqual(json.loads(f.getvalue()),{'format':live.OPS_FORMAT,'event':'failed_closed','phase':'candidate_read','category':'failed_closed','at_epoch':10})
        self.assertNotIn('RAW_SECRET',f.getvalue())
        with self.assertRaises(ValueError):live._event('failed_closed',phase='RAW_SECRET',category='failed_closed')
    def test_only_exact_sqlite_busy_is_retryable(self):
        busy=sqlite3.OperationalError('private detail');busy.sqlite_errorcode=sqlite3.SQLITE_BUSY
        disk=sqlite3.OperationalError('private detail');disk.sqlite_errorcode=sqlite3.SQLITE_IOERR
        self.assertTrue(live._busy(busy));self.assertFalse(live._busy(disk));self.assertTrue(live._busy(live.StandError('stand.busy')))
        self.assertFalse(live._busy(live.StandError('stand.private_file_required')))
    def test_run_startup_failure_has_safe_phase(self):
        with patch.object(live,'_lock',side_effect=live.StandError('stand.private_file_required')),patch.object(live.signal,'signal'),redirect_stdout(io.StringIO()) as f:
            self.assertEqual(live.main(['--root','/unused','run','--approve-live-neuraldeep']),1)
        v=json.loads(f.getvalue());self.assertEqual((v['event'],v['phase'],v['category']),('failed_closed','startup','private_file'))
