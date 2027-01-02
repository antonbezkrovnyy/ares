"""Differential proof for the F01 canonical and strict decode fast paths."""
import json,random,unittest
from ares_core import contracts as c


def reference(value,depth=0):
    # Previous exact implementation, deliberately independent of the fast path.
    if depth>c.MAX_DEPTH:raise ValueError('depth')
    t=type(value)
    if value is None:return 'null'
    if t is bool:return 'true' if value else 'false'
    if t is int and abs(value)<=c.MAX_INT:return str(value)
    if t is str:
        value.encode('utf-8','strict')
        return json.dumps(value,ensure_ascii=False,separators=(',',':'))
    if t is list:return '['+','.join(reference(v,depth+1) for v in value)+']'
    if t is dict:
        if any(type(k) is not str for k in value):raise ValueError('key')
        order=sorted(value,key=lambda k:k.encode('utf-16-be','strict'))
        return '{'+','.join(reference(k)+':'+reference(value[k],depth+1) for k in order)+'}'
    raise ValueError('type')


def old_load(data):
    if type(data) is bytes:
        if len(data)>c.MAX_WIRE_BYTES:raise ValueError('size')
        data=data.decode('utf-8','strict')
    elif type(data) is str:
        if len(data.encode('utf-8','strict'))>c.MAX_WIRE_BYTES:raise ValueError('size')
    else:raise ValueError('type')
    if data.startswith('\ufeff'):raise ValueError('bom')
    def pairs(values):
        out={}
        for k,v in values:
            if k in out:raise ValueError('duplicate')
            out[k]=v
        return out
    def no_number(_):raise ValueError('number')
    value=json.loads(data,object_pairs_hook=pairs,parse_float=no_number,parse_constant=no_number)
    reference(value).encode('utf-8');return value


class ContractDecodeEquivalence(unittest.TestCase):
    def test_exact_unicode_scalar_and_utf16_order(self):
        # ASCII control escaping, quotes/backslash, combining and astral values
        # including UTF-16-vs-codepoint key-order distinction.
        text=''.join(chr(i) for i in range(128))+'\u0085\u00ff\u0301\u2028\u2029\ud7ff\ue000\ufeff\uffff\U00010000\U0010ffff'
        d={'\ue000':text,'\U00010000':text[::-1],'ascii':{'z':1,'a':2},'\u0301':[]}
        self.assertEqual(c.canonical_json(d),reference(d).encode('utf-8'));self.assertEqual(c.load_json(c.canonical_json(d)),old_load(c.canonical_json(d)))
    def test_deterministic_nested_differential(self):
        rng=random.Random(314159);alphabet=['a','z','\x00','\n','"','\\','\u2028','é','\U00010000','\ue000','\U0010ffff']
        def tree(depth):
            n=rng.randrange(5 if depth>=5 else 7)
            if n==0:return None
            if n==1:return bool(rng.randrange(2))
            if n==2:return rng.choice([-c.MAX_INT,c.MAX_INT,-1,0,1,rng.randint(-999999,999999)])
            if n in (3,4):return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(12)))
            if n==5:return [tree(depth+1) for _ in range(rng.randrange(4))]
            return {''.join(rng.choice(alphabet) for _ in range(rng.randrange(8))):tree(depth+1) for _ in range(rng.randrange(4))}
        for _ in range(500):
            value=tree(0);expected=reference(value).encode('utf-8')
            self.assertEqual(c.canonical_json(value),expected);self.assertEqual(c.load_json(expected),old_load(expected))
            self.assertEqual(c.load_json(expected.decode()),value)
    def test_identical_rejection_boundaries(self):
        class Text(str):pass
        class List(list):pass
        class Dict(dict):pass
        invalid=[c.MAX_INT+1,-c.MAX_INT-1,1.0,('x',),{1:'x'},'\ud800',{'\udfff':0},Text('a'),List([1]),Dict(a=1)]
        too_deep=0
        for _ in range(c.MAX_DEPTH+1):too_deep=[too_deep]
        invalid.append(too_deep)
        for value in invalid:
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises((ValueError,UnicodeError)):reference(value)
                with self.assertRaises(c.ContractError):c.canonical_json(value)
        bad=[b'\xff',b'\xef\xbb\xbf{}','{"a":1,"a":2}','[1.0]','[1e2]','[NaN]','[Infinity]','"\\ud800"','{"\\udfff":0}',str(c.MAX_INT+1),str(-c.MAX_INT-1),'['*(c.MAX_DEPTH+1)+'0'+']'*(c.MAX_DEPTH+1),b' '* (c.MAX_WIRE_BYTES+1)]
        for value in bad:
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises((ValueError,UnicodeError,RecursionError)):old_load(value)
                with self.assertRaises(c.ContractError):c.load_json(value)
        valid='['*c.MAX_DEPTH+'0'+']'*c.MAX_DEPTH
        self.assertEqual(c.load_json(valid),old_load(valid))
