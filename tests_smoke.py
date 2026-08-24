"""Verificações básicas do núcleo de segurança, sem bibliotecas externas."""
import json, urllib.request, urllib.error

BASE="http://127.0.0.1:8000/api/"
def request(path, method="GET", data=None, token=None):
    headers={"Content-Type":"application/json"}
    if token: headers["Authorization"]="Bearer "+token
    raw=json.dumps(data).encode() if data else None
    return urllib.request.urlopen(urllib.request.Request(BASE+path,raw,headers=headers,method=method)).getcode()

assert request("auth/login","POST",{"email":"admin@reservadasgarcas.com","password":"Heron@2026"})==200
login=urllib.request.urlopen(urllib.request.Request(BASE+"auth/login",json.dumps({"email":"morador@reservadasgarcas.com","password":"Heron@2026"}).encode(),{"Content-Type":"application/json"},method="POST"))
token=json.load(login)["token"]
try:
    request("devices",token=token)
    raise AssertionError("Morador não deve acessar dispositivos")
except urllib.error.HTTPError as exc:
    assert exc.code==403
print("smoke tests ok")
