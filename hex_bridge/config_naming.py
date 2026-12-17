"""Rename config labels only; no credentials or connection options are changed."""
import base64,json,os,re,tempfile
from urllib.parse import quote
PATH=os.path.join(os.getenv('JINX_DATA','/var/lib/pasarguard'),'hex_name.json')
def clean(n):
    n=re.sub(r'[\x00-\x1f\x7f<>{}"\'\\#%&]','',str(n or ''));return ' '.join(n.split())[:32]
def get_name():
    try:
        with open(PATH,encoding='utf-8') as fh:return clean(json.load(fh).get('name')) or 'HEX'
    except (OSError,ValueError,AttributeError):return 'HEX'
def set_name(n):
    n=clean(n)
    if not n:raise ValueError('empty')
    fd,tmp=tempfile.mkstemp(dir=os.path.dirname(PATH))
    with os.fdopen(fd,'w',encoding='utf-8') as fh:json.dump({'name':n},fh,ensure_ascii=False)
    os.chmod(tmp,0o644);os.replace(tmp,PATH);return n
SUPPORTED={'vless','trojan','ss','hysteria2','hy2','tuic'}
def hex_name(link,name=None):
    if not isinstance(link,str):return link
    name=clean(name) or get_name()
    scheme=link.split('://',1)[0].lower()
    try:
        if scheme=='vmess':
            data=link[8:].replace('-','+').replace('_','/')
            obj=json.loads(base64.b64decode(data+'='*((-len(data))%4)).decode())
            obj['ps']=name
            return 'vmess://'+base64.b64encode(json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode()).decode()
        if scheme in SUPPORTED:return link.split('#',1)[0]+'#'+quote(name)
    except (ValueError,TypeError,UnicodeError):pass
    return link
