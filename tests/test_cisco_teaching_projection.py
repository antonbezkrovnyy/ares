"""No original corpus rows in tests; independently written synthetic grammar controls."""
import hashlib,ipaddress,os,re,stat
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,mock
from ares_core.corpus_benchmark import CISCO,Record,group_split
from ares_core import cisco_teaching_projection as projection

SEED=b'local-test-projection-seed-32bytes'
# Original-like values below are deliberately authored synthetic controls only.
HEADER='<166>Mar  8 2023 11:22:33'
PORTS='Deny tcp src original-zone#1-a:198.51.100.10/12345 dst private-zone:203.0.113.20/443 by access-group "original-acl_22"'
ICMP='Deny icmp src source-zone:198.51.100.10 dst dst-zone:203.0.113.20 (type 8, code 0) by access-group "original-acl_22"'
NUMBERED='Deny protocol 47 src source-zone:198.51.100.10 dst dst-zone:203.0.113.20 by access-group "original-acl_22"'
HASH=' [0x0, 0xabcdef12]'
ACL='access-list private_acl denied tcp zone-one/198.51.100.10(12345) -> zone-two/203.0.113.20(443) hit-cnt 3 '
def raw(vendor='ASA',code='106023',body=PORTS+HASH,host='',severity='4'):
    return (HEADER+(' '+host+' ' if host else '')+f': %{vendor}-{severity}-{code}: '+body).encode('ascii')

class TeachingProjectionTests(TestCase):
    def test_exact_families_host_forms_and_no_input_values(self):
        cases=[
            (raw(),'asa-106023-ports-hostless','hostless'),
            (raw(host='original-host.local'),'asa-106023-ports-host','text_host'),
            (raw(host='192.0.2.90'),'asa-106023-ports-host','ip_host'),
            (raw('PIX',body=PORTS,host='192.0.2.90'),'pix-106023-ports-host','ip_host'),
            (raw(body=ICMP+HASH),'asa-106023-icmp-hostless','hostless'),
            (raw(body=ICMP+HASH,host='private-device'),'asa-106023-icmp-host','text_host'),
            (raw('PIX',body=ICMP,host='192.0.2.90'),'pix-106023-icmp-host','ip_host'),
            (raw(body=NUMBERED+HASH),'asa-106023-numbered-hostless','hostless'),
            (raw(code='106100',body=ACL+'first hit'+HASH,host='device/context'),'asa-106100-first-hit-host','slash_host'),
            (raw(code='106100',body=ACL+'30-second interval'+HASH,host='192.0.2.90',severity='6'),'asa-106100-interval-host','ip_host'),
            (raw(code='106100',body=ACL+'30-second interval'+HASH,severity='5'),'asa-106100-interval-hostless','hostless')]
        for i,(r,family,hostkind) in enumerate(cases):
            with self.subTest(family=family,hostkind=hostkind):
                label,generated=projection.project(r,SEED,i)
                self.assertEqual(label,family)
                self.assertEqual(projection.project(r,SEED,i),(label,generated))
                self.assertEqual(projection.shape(generated)[2],hostkind)
                for marker in (b'original-zone',b'original-acl',b'original-host',b'private-zone',b'private_acl',b'private-device',b'2023',b'abcdef12'):
                    self.assertNotIn(marker,generated)
                ips=re.findall(projection.IP,generated.decode())
                self.assertTrue(all(any(ipaddress.IPv4Address(x) in ipaddress.IPv4Network(n+'.0/24') for n in projection.DOC_NETS) for x in ips))
                self.assertEqual(generated.count(b' [0x'),r.count(b' [0x'))
                self.assertIn(b'%'+(b'PIX' if b'%PIX' in r else b'ASA'),generated)
                self.assertEqual(b'  ' in generated,b'  ' in r)
                self.assertNotEqual(r,generated)

    def test_unreviewed_shape_rejects_not_redacts(self):
        for r in (b'<14>unknown,long,csv,private-marker',raw()+b' EXTRA',
                  raw(body=PORTS.replace('12345','99999')+HASH),
                  raw('PIX',body=PORTS+HASH,host='192.0.2.90'),
                  raw(body=PORTS.replace('198.51.100.10','999.0.0.1')+HASH),
                  raw(body=PORTS.replace('original-zone#1-a','private value')+HASH),
                  raw(code='106100',body=ACL+'first hit'+HASH)):
            with self.assertRaisesRegex(projection.ProjectionError,'unsupported_shape'):
                projection.project(r,SEED,1)

    def test_train_only_exact_split_and_private_projection_receipt(self):
        rows=[Record(CISCO,1,raw()),Record(CISCO,2,b'unsupported-private-csv'),
              Record(CISCO,3,b'holdout-do-not-read'),Record(CISCO,4,b'control-do-not-read'),
              Record('other.log',1,b'other-source-do-not-read')]
        actual=projection.project
        visited=[]
        def checked(value,seed,ordinal):
            visited.append(value)
            if value not in (rows[0].raw,rows[1].raw):raise AssertionError('withheld data reached generator')
            return actual(value,seed,ordinal)
        with mock.patch.object(projection,'project',side_effect=checked):
            teaching,report=projection.generate(rows,['train','train','holdout','control','train'],SEED)
        self.assertEqual(visited,[rows[0].raw,rows[1].raw])
        self.assertEqual(report['train_projected'],1)
        self.assertEqual(report['train_unsupported'],1)
        self.assertEqual(report['control_or_holdout_projected'],0)
        self.assertEqual(projection.generate(rows,['train','train','holdout','control','train'],SEED),(teaching,report))
        with TemporaryDirectory() as td:
            root=Path(td)/'fixture';manifest=projection.write_output(root,teaching,{'report':report,'classification':'generated_synthetic_fixture_candidates'})
            self.assertEqual(stat.S_IMODE(root.stat().st_mode),0o700)
            for x in manifest['files'].values():
                path=root/x['file'];self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),x['sha256'])
                for marker in (b'original-zone',b'unsupported-private-csv',b'holdout-do-not-read',b'control-do-not-read'):self.assertNotIn(marker,path.read_bytes())
            with self.assertRaises(FileExistsError):projection.write_output(root,teaching,manifest)

    def test_group_split_reproducibility_and_exact_duplicate_boundary(self):
        r=raw()
        rows=[Record(CISCO,1,r,True),Record(CISCO,32,r),Record(CISCO,17,raw(body=ICMP+HASH))]
        labels,info=group_split(rows,SEED)
        self.assertEqual(labels[:2],['train','train'])
        self.assertEqual(info['exact_duplicate_cross_split'],0)
        self.assertEqual(group_split(rows,SEED),(labels,info))

    def test_padded_day_and_port_width_preserve_lexical_shape(self):
        value=raw().replace(b'Mar  8',b'Mar 08').replace(b'/443',b'/00443')
        _,generated=projection.project(value,SEED,4)
        _,_,_,h,b=projection.shape(generated)
        self.assertRegex(h['day'],r'^0[1-9]$')
        self.assertRegex(b['dst_port'],r'^0[0-9]{4}$')
        self.assertNotEqual(b['src_ip'],'198.51.100.10')
        self.assertNotEqual(b['dst_ip'],'203.0.113.20')

    def test_no_approval_no_corpus_read_and_private_salt(self):
        with mock.patch.object(projection,'read_corpus',side_effect=AssertionError('no read before approval')):
            with self.assertRaisesRegex(projection.ProjectionError,'local_projection_approval'):
                projection.run('/unused',SEED,'/unused',approve=False)
        with TemporaryDirectory() as td:
            p=Path(td)/'salt'
            p.write_bytes(SEED);p.chmod(0o644)
            with self.assertRaises(projection.ProjectionError):projection._private_read(p,256)
            p.chmod(0o600);self.assertEqual(projection._private_read(p,256),SEED)
            q=p.with_name('link');q.symlink_to(p)
            with self.assertRaises(OSError):projection._private_read(q,256)
