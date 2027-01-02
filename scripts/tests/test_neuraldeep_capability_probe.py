import importlib.util,io,json,ssl,unittest
from pathlib import Path
from unittest import mock
p=Path(__file__).resolve().parents[1]/'neuraldeep-capability-probe.py';spec=importlib.util.spec_from_file_location('cap',p);C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)
class Tests(unittest.TestCase):
    def test_exact_two_gets_no_model_request_or_body_leak(self):
        methods=[]
        def conn(host,port,**kw):
            self.assertEqual((host,port),(C.HOST,443));self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED);self.assertTrue(kw['context'].check_hostname)
            x=mock.Mock();r=x.getresponse.return_value;r.status=200;r.getheader.side_effect=lambda n,d=None:{'Content-Type':'application/json','Content-Encoding':'identity'}.get(n,d)
            def send(method,path,headers):
                methods.append((method,path));self.assertEqual(headers['Authorization'],'Bearer synthetic-key')
                v={'data':[{'id':C.MODEL},{'id':'PRIVATE_MODEL_OTHER'}]} if path.endswith('models') else {'decision':{'can_request':True,'notices':['PRIVATE_NOTICE']},'key':{'status':'ok','balance':123},'chat':{'cooldown_sec':0,'session':{'remaining':10}}}
                r.read1.side_effect=io.BytesIO(json.dumps(v).encode()).read
            x.request.side_effect=send;return x
        with mock.patch.object(C.http.client,'HTTPSConnection',side_effect=conn),mock.patch('socket.socket',side_effect=AssertionError('no external socket')):
            v=C.probe('synthetic-key')
        self.assertEqual(methods,[('GET','/v1/models'),('GET','/v1/limits')]);self.assertTrue(v['model_listed']);self.assertTrue(v['chat_can_request']);self.assertTrue(v['key_ok']);self.assertFalse(v['specific_model_entitlement_verified']);self.assertNotIn('PRIVATE',str(v));self.assertEqual(v['chat_requests'],0)
    def test_non200_never_reads_or_follows(self):
        x=mock.Mock();r=x.getresponse.return_value;r.status=403
        with mock.patch.object(C.http.client,'HTTPSConnection',return_value=x):v=C.probe('synthetic-key')
        r.read1.assert_not_called();self.assertEqual(v['models_status'],403);self.assertIsNone(v['model_listed']);self.assertFalse(v['retry_authorized']);self.assertEqual(x.request.call_count,2)
    def test_model_listing_not_entitlement(self):
        def get(path,key):return (200,{'data':[{'id':C.MODEL}]}) if path.endswith('models') else (200,{'decision':{'can_request':False},'key':{'status':'blocked'}})
        v=C.probe('synthetic-key',get=get);self.assertTrue(v['model_listed']);self.assertFalse(v['chat_can_request']);self.assertFalse(v['key_ok']);self.assertFalse(v['specific_model_entitlement_verified'])
