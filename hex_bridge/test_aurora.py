import ast,base64,copy,json,re,sys,time,unittest
from pathlib import Path
from config_naming import hex_name
ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
import cleanip
class AuroraTests(unittest.TestCase):
    def test_uri_names_preserve_connection_data(self):
        for scheme in ['vless','trojan','ss','hysteria2','hy2','tuic']:
            value=scheme+'://private@edge.example:443?type=ws&path=%2Fhello%3Fed%3D2560&security=tls#old%20name'
            renamed=hex_name(value)
            self.assertEqual(renamed.split('#')[0],value.split('#')[0])
            self.assertEqual(renamed.split('#')[1],'HEX')
            self.assertEqual(hex_name(renamed),renamed)
    def test_vmess_only_ps_changes(self):
        obj={'ps':'نام قدیم','id':'private-id','add':'edge.example','port':'443','host':'edge.example','path':'/x?ed=2560','tls':'tls','net':'ws'}
        uri='vmess://'+base64.b64encode(json.dumps(obj).encode()).decode()
        new=json.loads(base64.b64decode(hex_name(uri)[8:]))
        self.assertEqual(new,{**obj,'ps':'HEX'})
        self.assertEqual(hex_name(hex_name(uri)),hex_name(uri))
    def test_invalid_and_unknown_untouched(self):
        for x in ['vmess://!','wireguard://opaque#old','https://example.com/#section',None]:self.assertEqual(hex_name(x),x)
    def test_clean_ip_rewrite(self):
        uri='vless://abc@edge.example:443?type=ws&path=%2Fws&security=tls#old'
        value=cleanip.rewrite(uri,'192.0.2.1',8443,'FLAG IP1')
        self.assertTrue(value.endswith('#HEX'))
        self.assertIn('@192.0.2.1:8443?',value)
        self.assertIn('sni=edge.example',value)
        self.assertIn('host=edge.example',value)
    def test_clean_ip_fallback_names(self):
        old_fetch,old_valid,old_load=cleanip._fetch,cleanip.valid_token,cleanip.load
        try:
            cleanip._fetch=lambda *_: (['vless://abc@example.com:443#OLD'],{})
            cleanip.valid_token=lambda _:True
            cleanip.load=lambda _:None
            code,headers,body=cleanip.build_sub('mock-token')
            self.assertEqual(code,200)
            self.assertEqual(base64.b64decode(body).decode(),'vless://abc@example.com:443#HEX')
            self.assertEqual(base64.b64decode(headers['profile-title'].split(':',1)[1]),b'HEX')
        finally:cleanip._fetch,cleanip.valid_token,cleanip.load=old_fetch,old_valid,old_load
    def test_hosts_migration_is_idempotent(self):
        tree=ast.parse((ROOT/'bootstrap.py').read_text())
        names={'_norm','_addr','_is_shield','_differs','_put_shield','ensure_hosts','as_list'}
        selected=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name in names]
        hosts=[];calls=[]
        inbounds=[('JX-VLESS-WS-1','vless',10001,'ws','/ws/','chrome','OLD','pro'),('JX-VMESS-WS','vmess',10004,'ws','/gw/','edge','OLD','std')]
        fragment={'xray':{'packets':'tlshello','length':'100-200','interval':'10-20'}}
        hosts.extend([{'id':1,'inbound_tag':inbounds[0][0],'address':['edge.example'],'remark':'OLD'}, {'id':2,'inbound_tag':inbounds[0][0],'address':['edge.example'],'remark':'🛡 OLD','fragment_settings':fragment}])
        def request(method,path,body=None):
            if method=='GET':return 200,{'hosts':copy.deepcopy(hosts)}
            calls.append((method,path))
            if method=='POST':hosts.append({**copy.deepcopy(body),'id':max([h['id'] for h in hosts]+[0])+1})
            if method=='PUT':
                target=int(path.rsplit('/',1)[1]);hosts[next(i for i,h in enumerate(hosts) if h['id']==target)]=copy.deepcopy(body)
            if method=='DELETE':hosts[:]=[h for h in hosts if h['id']!=int(path.rsplit('/',1)[1])]
            return 200,{}
        ns={'time':time,'json':json,'get_domain':lambda:'edge.example','MY_LOC':('🌐','Local'),'load_locations':lambda:{},'STALE':1000,'QUIET':{},'INBOUNDS':inbounds,'SHIELD':{inbounds[0][0]:'🛡 OLD'},'SHIELD_MARK':'🛡','SHIELD_OFF':{},'FRAGMENT':fragment,'TITLE':'HEX','EARLY_DATA':'?ed=2560','IP_INBOUNDS':[],'req':request,'must':lambda m,p,b=None:request(m,p,b)[1],'log':lambda *_:None,'ensure_settings':lambda _:None}
        ns['refresh_title']=lambda:None;ns.setdefault('REMARK','{USERNAME}')
        exec(compile(ast.Module(body=selected,type_ignores=[]),'bootstrap_functions','exec'),ns)
        self.assertFalse(ns['_is_shield']({'remark':'HEX','fragment_settings':{'xray':None}}))
        self.assertFalse(ns['_is_shield']({'remark':'HEX','fragment_settings':{'xray':{'packets':None,'length':None}}}))
        ns['ensure_hosts']()
        self.assertEqual(len(hosts),3)
        self.assertEqual({h['remark'] for h in hosts},{'{USERNAME}'})
        self.assertEqual(sum(bool(h.get('fragment_settings')) for h in hosts),1)
        ns['QUIET']['settings_for']='edge.example';calls.clear();ns['ensure_hosts']()
        self.assertEqual(calls,[],'second run must not recreate or merge Shield hosts')
if __name__=='__main__':unittest.main()
