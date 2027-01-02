import sqlite3
import unittest
from ares_core.contracts import canonical_json,content_digest
from ares_core.stand_learning_observer import projection

class LearningObserverTests(unittest.TestCase):
    def test_absence_does_not_create_journals(self):
        with sqlite3.connect(':memory:') as db:
            self.assertEqual(projection(db,'{}','s','o')['supervisor_authority'],'not_recorded')
            self.assertEqual(db.execute('SELECT count(*) FROM sqlite_master').fetchone()[0],0)

    def test_scoped_closed_projection_and_receipt_integrity(self):
        with sqlite3.connect(':memory:') as db:
            db.executescript('''
            CREATE TABLE stand_learning_supervisor(scope,source,operator_id,binding,binding_digest,revoked);
            CREATE TABLE stand_learning_work(scope,source,operator_id,state);
            CREATE TABLE stand_family_parser(scope,source,operator_id,receipt);
            CREATE TABLE stand_family_semantic(scope,source,operator_id);
            CREATE TABLE stand_learning_execution(scope,source,operator_id,receipt,receipt_digest);
            CREATE TABLE stand_supervisor_temporal_ticks(scope,source,operator_id,state);
            ''')
            k=('{}','s','o');other=('{}','other','o')
            b={'scope':{},'source':'s','operator_id':'o','private':'SECRET-REDACT'}
            blob=canonical_json(b).decode();db.execute('INSERT INTO stand_learning_supervisor VALUES(?,?,?,?,?,?)',(*k,blob,content_digest(b),0))
            for i,st in [(k,'prepared'),(k,'SECRET-RAW'),(other,'prepared')]:db.execute('INSERT INTO stand_learning_work VALUES(?,?,?,?)',(*i,st))
            for i,st in [(k,'staged'),(other,'staged'),(k,'SECRET-LEAK')]:db.execute('INSERT INTO stand_family_parser VALUES(?,?,?,?)',(*i,canonical_json({'state':st,'raw':'SECRET-MATERIAL'}).decode()))
            for i in [k,other]:db.execute('INSERT INTO stand_family_semantic VALUES(?,?,?)',i)
            v={'state':'assembled','raw':'SECRET-RECEIPT'}
            db.execute('INSERT INTO stand_learning_execution VALUES(?,?,?,?,?)',(*k,canonical_json(v).decode(),content_digest(v)))
            db.execute('INSERT INTO stand_supervisor_temporal_ticks VALUES(?,?,?,?)',(*k,'claimed'))
            before=db.total_changes;r=projection(db,*k)
            self.assertEqual(r['supervisor_authority'],'approval_recorded');self.assertEqual(r['execution'],'assembled')
            self.assertEqual(r['learning_work']['prepared'],1);self.assertEqual(r['learning_work']['other'],1)
            self.assertEqual(r['family_parser']['staged'],1);self.assertEqual(r['family_parser']['other'],1)
            self.assertEqual(r['semantic_manifests'],1);self.assertEqual(r['temporal_ticks']['claimed'],1)
            self.assertNotIn('SECRET',str(r));self.assertEqual(before,db.total_changes)
            db.execute('UPDATE stand_learning_execution SET receipt_digest=?',('wrong',));self.assertEqual(projection(db,*k)['execution'],'unavailable')
