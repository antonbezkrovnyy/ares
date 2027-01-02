"""Offline resolver guard proof; no network, no provider secret."""
import importlib.util,socket,unittest,contextlib,io
from unittest import mock
from private_pg_dns import private_pg_dns

@unittest.skipUnless(importlib.util.find_spec('psycopg'),'psycopg needed')
class GuardTests(unittest.TestCase):
    def test_exact_disposable_lookup_cached_and_provider_denied(self):
        a=(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',('172.21.0.2',5432))
        with mock.patch('socket.getaddrinfo',return_value=[a]) as resolver:
            with private_pg_dns('host=postgres port=5432 dbname=ares user=ares'):
                self.assertEqual(socket.getaddrinfo('postgres','5432',type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP),[a])
                for name,port in (('api.neuraldeep.ru',443),('pg-control-db',5432),('postgres',443)):
                    with self.assertRaisesRegex(AssertionError,'pg_fixture.dns_denied'):socket.getaddrinfo(name,port,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP)
            resolver.assert_called_once()
    def test_mixed_public_and_arbitrary_host_denied_before_use(self):
        private=(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',('172.21.0.2',5432));public=(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',('8.8.8.8',5432))
        with mock.patch('socket.getaddrinfo',return_value=[private,public]) as resolver:
            with self.assertRaisesRegex(AssertionError,'pg_fixture.dns_host_denied'):private_pg_dns('host=api.neuraldeep.ru port=5432')
            resolver.assert_not_called()
            with self.assertRaisesRegex(AssertionError,'pg_fixture.dns_nonprivate'):private_pg_dns('host=postgres port=5432')
            resolver.assert_called_once()
    def test_numeric_local_keeps_all_dns_blocked(self):
        with mock.patch('socket.getaddrinfo',side_effect=AssertionError('unexpected resolution')) as resolver:
            with private_pg_dns('host=127.0.0.1 port=32971'):
                with self.assertRaisesRegex(AssertionError,'pg_fixture.dns_denied'):socket.getaddrinfo('api.neuraldeep.ru',443,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP)
            resolver.assert_not_called()
    def test_installed_fixture_failure_output_closed(self):
        import stand_pg_installed_fixture as h
        for err,expected in ((RuntimeError('PRIVATE_SECRET'),'failed_closed'),(h.FixtureError('concurrent_handoffs'),'concurrent_handoffs'),(AssertionError('PRIVATE_SECRET'),'network_or_fixture_guard')):
            out=io.StringIO()
            with mock.patch.object(h,'snapshot',side_effect=err),mock.patch('sys.argv',['fixture','snapshot']),contextlib.redirect_stdout(out):self.assertEqual(h.main(),1)
            self.assertEqual(out.getvalue(),'pg_installed_ci.fixture_snapshot_'+expected+'\n')
