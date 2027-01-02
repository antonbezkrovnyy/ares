"""Default-discovery tests for private K01 research command/secret policy."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ares_core import stand_pg_compose as pg


class ResearchPolicyTests(unittest.TestCase):
    def test_external_and_abbreviated_routes_rejected(self):
        for opt in ('--authorize-external-model','--authorize-ext','--temporal-address=peer',
                    '--temporal-a','--roo','--runtime','--root=/tmp/elsewhere'):
            with self.subTest(opt=opt), self.assertRaisesRegex(pg.ComposeKnowledgeError,'research_policy'):
                pg.research(['run',opt])

    def test_secret_file_is_read_only_regular_and_exact(self):
        with tempfile.TemporaryDirectory() as td,patch.object(pg,'SECRET_DIR',Path(td)):
            f=Path(td)/'app'
            f.write_bytes(b'a'*64+b'\n');f.chmod(0o444)
            self.assertEqual(pg._secret('app'),'a'*64)
            f.chmod(0o644)
            with self.assertRaisesRegex(pg.ComposeKnowledgeError,'credential_file'):pg._secret('app')


if __name__=='__main__':unittest.main()
