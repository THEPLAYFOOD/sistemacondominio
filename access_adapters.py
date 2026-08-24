"""Adaptadores oficiais de controle de acesso.

Credenciais nunca são gravadas aqui: o serviço recebe-as do cofre/agent local
no momento da chamada. Os dispositivos devem estar em rede privada ou VPN.
"""
import base64, json, time
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPDigestAuthHandler, HTTPPasswordMgrWithDefaultRealm, urlopen

class DeviceError(Exception): pass

def _json(request, opener=None):
    try:
        with (opener.open(request, timeout=10) if opener else urlopen(request, timeout=10)) as response:
            return json.loads(response.read() or b"{}")
    except Exception as exc: raise DeviceError(str(exc)) from exc

class IntelbrasAdapter:
    """API CGI Intelbras/Dahua com autenticação Digest."""
    def __init__(self, base_url, username, password):
        self.base_url=base_url.rstrip('/'); mgr=HTTPPasswordMgrWithDefaultRealm(); mgr.add_password(None,self.base_url,username,password); self.opener=build_opener(HTTPDigestAuthHandler(mgr))
    def status(self): return _json(Request(self.base_url+"/cgi-bin/magicBox.cgi?action=getSystemInfo"),self.opener)
    def enroll_face(self, user_id, name, image_bytes):
        if len(image_bytes)>100*1024: raise DeviceError("Intelbras: imagem acima de 100 KB.")
        payload=json.dumps({"UserID":str(user_id),"Info":{"UserName":name,"PhotoData":[base64.b64encode(image_bytes).decode()]}}).encode()
        return _json(Request(self.base_url+"/cgi-bin/FaceInfoManager.cgi?action=add",payload,{"Content-Type":"application/json"}),self.opener)

class ControlIdAdapter:
    """API REST da linha Acesso Control iD."""
    def __init__(self, base_url, username, password): self.base_url=base_url.rstrip('/'); self.username=username; self.password=password
    def login(self): return _json(Request(self.base_url+"/login.fcgi",json.dumps({"login":self.username,"password":self.password}).encode(),{"Content-Type":"application/json"})).get("session")
    def enroll_face(self, user_id, image_bytes):
        if len(image_bytes)>2*1024*1024: raise DeviceError("Control iD: imagem acima de 2 MB.")
        session=self.login()
        if not session: raise DeviceError("Control iD não retornou sessão.")
        qs=urlencode({"user_id":str(user_id),"timestamp":str(int(time.time())),"match":"1","session":session})
        return _json(Request(self.base_url+"/user_set_image.fcgi?"+qs,image_bytes,{"Content-Type":"application/octet-stream"}))
