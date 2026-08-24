"""Heron Gestão - backend Python stdlib, executável sem instalação."""
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse
import base64, hashlib, hmac, json, os, secrets, sqlite3, time, ipaddress
from access_adapters import IntelbrasAdapter, ControlIdAdapter, DeviceError

ROOT = Path(__file__).parent
DB = ROOT / "heron.db"
SECRET = os.environ.get("HERON_SECRET", "troque-esta-chave-em-producao").encode()
TTL = 60 * 60 * 8
RESOURCES = {"units", "residents", "vehicles", "announcements", "reservations", "tickets", "occurrences", "devices", "dependents", "visitors", "providers", "packages", "common_areas", "assemblies", "documents", "employees", "contracts", "maintenances", "projects", "cameras", "credentials", "access_rules", "notifications", "support_tickets", "integrations", "modules", "suggestions"}
RESOURCE_FIELDS = {
    "units":{"tower","number","floor","spaces","status"}, "residents":{"name","email","phone","unit","tower","relationship","status"}, "vehicles":{"plate","brand","model","color","unit","tower","resident","status"}, "announcements":{"title","body","audience","created_at"}, "reservations":{"area","resident","unit","tower","date","time","status"}, "tickets":{"title","category","priority","status","resident","unit","tower"}, "occurrences":{"title","location","priority","status","created_at","unit","tower"}, "devices":{"name","type","manufacturer","location","status","last_seen"},
    "dependents":{"name","relationship","unit","tower","status"}, "visitors":{"name","document","unit","tower","date","time","status"}, "providers":{"name","company","service","phone","unit","tower","status"}, "packages":{"recipient","unit","tower","received_at","status","withdrawn_by"}, "common_areas":{"name","rules","opening_hours","status"}, "assemblies":{"title","date","agenda","status"}, "documents":{"title","category","url","status"}, "employees":{"name","role","company","schedule","status"}, "contracts":{"title","company","expires_at","status"}, "maintenances":{"title","asset","due_date","status"}, "projects":{"title","company","progress","status"}, "cameras":{"name","location","stream_url","status"}, "credentials":{"person","credential_type","unit","tower","valid_until","status"}, "access_rules":{"title","person_type","schedule","status"}, "notifications":{"title","body","audience","status"}, "support_tickets":{"title","category","priority","status"}, "integrations":{"name","provider","status","last_sync"}, "modules":{"name","status","details"}, "suggestions":{"title","body","status"}
}

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def password(value): return hashlib.pbkdf2_hmac("sha256", value.encode(), b"heron-demo", 120000).hex()
def rows(cur): return [dict(x) for x in cur.fetchall()]

def token_for(user):
    body = base64.urlsafe_b64encode(json.dumps({"id":user["id"],"role":user["role"],"condominium_id":user["condominium_id"],"support":user.get("support",False),"exp":int(time.time())+TTL}).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"

def parse_token(value):
    try:
        body, sig = value.split(".")
        if not hmac.compare_digest(sig, hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()): return None
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body)%4)))
        return data if data["exp"] > time.time() else None
    except Exception: return None

class AccessDeviceAdapter:
    """Contrato para Intelbras, ControlID, Hikvision etc. Implementar apenas após API oficial."""
    def connect(self): raise NotImplementedError
    def get_status(self): raise NotImplementedError
    def register_credential(self, credential): raise NotImplementedError
    def sync_credentials(self): raise NotImplementedError
    def get_events(self): raise NotImplementedError
    def open_gate(self): raise NotImplementedError

def seed():
    con = db(); c = con.cursor()
    c.executescript('''
    CREATE TABLE IF NOT EXISTS companies(id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS condominiums(id INTEGER PRIMARY KEY, company_id INTEGER, name TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, password_hash TEXT, role TEXT, condominium_id INTEGER, active INTEGER DEFAULT 1);
    CREATE TABLE IF NOT EXISTS units(id INTEGER PRIMARY KEY, condominium_id INTEGER, tower TEXT, number TEXT, floor TEXT, spaces INTEGER, status TEXT);
    CREATE TABLE IF NOT EXISTS residents(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, email TEXT, phone TEXT, unit TEXT, relationship TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS vehicles(id INTEGER PRIMARY KEY, condominium_id INTEGER, plate TEXT, brand TEXT, model TEXT, color TEXT, unit TEXT, resident TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, body TEXT, audience TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS reservations(id INTEGER PRIMARY KEY, condominium_id INTEGER, area TEXT, resident TEXT, date TEXT, time TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, category TEXT, priority TEXT, status TEXT, resident TEXT);
    CREATE TABLE IF NOT EXISTS occurrences(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, location TEXT, priority TEXT, status TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, type TEXT, manufacturer TEXT, location TEXT, status TEXT, last_seen TEXT);
    CREATE TABLE IF NOT EXISTS financial_entries(id INTEGER PRIMARY KEY, condominium_id INTEGER, description TEXT, kind TEXT, amount REAL, category TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS access_events(id INTEGER PRIMARY KEY, condominium_id INTEGER, person TEXT, device TEXT, credential TEXT, result TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, condominium_id INTEGER, user_id INTEGER, action TEXT, entity TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS dependents(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, relationship TEXT, unit TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS visitors(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, document TEXT, unit TEXT, date TEXT, time TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS providers(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, company TEXT, service TEXT, phone TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS packages(id INTEGER PRIMARY KEY, condominium_id INTEGER, recipient TEXT, unit TEXT, received_at TEXT, status TEXT, withdrawn_by TEXT);
    CREATE TABLE IF NOT EXISTS common_areas(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, rules TEXT, opening_hours TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS assemblies(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, date TEXT, agenda TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS documents(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, category TEXT, url TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, role TEXT, company TEXT, schedule TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS contracts(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, company TEXT, expires_at TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS maintenances(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, asset TEXT, due_date TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, company TEXT, progress TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS cameras(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, location TEXT, stream_url TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS credentials(id INTEGER PRIMARY KEY, condominium_id INTEGER, person TEXT, credential_type TEXT, valid_until TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS access_rules(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, person_type TEXT, schedule TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, body TEXT, audience TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS support_tickets(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, category TEXT, priority TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS integrations(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, provider TEXT, status TEXT, last_sync TEXT);
    CREATE TABLE IF NOT EXISTS modules(id INTEGER PRIMARY KEY, condominium_id INTEGER, name TEXT, status TEXT, details TEXT);
    CREATE TABLE IF NOT EXISTS suggestions(id INTEGER PRIMARY KEY, condominium_id INTEGER, title TEXT, body TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS device_connections(id INTEGER PRIMARY KEY, condominium_id INTEGER, device_id INTEGER, manufacturer TEXT, host TEXT, port INTEGER, username TEXT, secret_ref TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS facial_enrollments(id INTEGER PRIMARY KEY, condominium_id INTEGER, device_id INTEGER, person TEXT, manufacturer_user_id TEXT, manufacturer TEXT, status TEXT, created_at TEXT, result TEXT);
    ''')
    # Migração leve para instalações já existentes.
    additions={
      "residents":["tower TEXT"],"vehicles":["tower TEXT"],"dependents":["tower TEXT"],"visitors":["tower TEXT"],"providers":["unit TEXT","tower TEXT"],"packages":["tower TEXT"],"reservations":["unit TEXT","tower TEXT"],"tickets":["unit TEXT","tower TEXT"],"occurrences":["unit TEXT","tower TEXT"],"credentials":["unit TEXT","tower TEXT"],"access_events":["unit TEXT","tower TEXT","vehicle TEXT"],"facial_enrollments":["unit TEXT","tower TEXT"]}
    for table, columns in additions.items():
        present={x[1] for x in c.execute(f"PRAGMA table_info({table})")}
        for column in columns:
            if column.split()[0] not in present: c.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
    if not c.execute("SELECT count(*) FROM users").fetchone()[0]:
        c.execute("INSERT INTO companies VALUES(1,?)", ("Send High Tech",))
        c.execute("INSERT INTO condominiums VALUES(1,1,?,?)", ("Condomínio Reserva das Garças 1", "Ativo"))
        users=[("Gabriel Melo","superadmin@sendhightech.com","SUPER_ADMIN",None),("Ana Costa","admin@reservadasgarcas.com","SINDICO",1),("Maria Oliveira","morador@reservadasgarcas.com","MORADOR",1)]
        c.executemany("INSERT INTO users(name,email,password_hash,role,condominium_id) VALUES(?,?,?,?,?)",[(n,e,password("Heron@2026"),r,t) for n,e,r,t in users])
        c.executemany("INSERT INTO units(condominium_id,tower,number,floor,spaces,status) VALUES(1,?,?,?,?,?)",[("A","101","1",1,"Ocupada"),("A","302","3",2,"Ocupada"),("B","204","2",1,"Disponível")])
        c.executemany("INSERT INTO residents(condominium_id,name,email,phone,unit,relationship,status) VALUES(1,?,?,?,?,?,?)",[("Maria Oliveira","maria@email.com","(85) 98888-2222","Apto 302 - Bloco A","Proprietária","Ativo"),("João da Silva","joao@email.com","(85) 99999-1111","Apto 101 - Bloco A","Inquilino","Ativo")])
        c.executemany("INSERT INTO vehicles(condominium_id,plate,brand,model,color,unit,resident,status) VALUES(1,?,?,?,?,?,?,?)",[("RGT2A54","Toyota","Corolla","Prata","Apto 302","Maria Oliveira","Ativo"),("HRO2026","Honda","Civic","Preto","Apto 101","João da Silva","Ativo")])
        c.executemany("INSERT INTO announcements(condominium_id,title,body,audience,created_at) VALUES(1,?,?,?,?)",[("Manutenção do elevador","Elevador social em manutenção nesta quarta-feira.","Todos","22/08/2026"),("Assembleia extraordinária","Participe da assembleia no salão de festas.","Todos","20/08/2026")])
        c.executemany("INSERT INTO reservations(condominium_id,area,resident,date,time,status) VALUES(1,?,?,?,?,?)",[("Salão de Festas","Maria Oliveira","23/08/2026","18:00","Reservado"),("Churrasqueira","João da Silva","24/08/2026","12:00","Pendente")])
        c.executemany("INSERT INTO tickets(condominium_id,title,category,priority,status,resident) VALUES(1,?,?,?,?,?)",[("Vazamento de água","Hidráulica","Alta","Aberto","João da Silva"),("Lâmpada queimada","Manutenção","Média","Em análise","Maria Oliveira")])
        c.executemany("INSERT INTO occurrences(condominium_id,title,location,priority,status,created_at) VALUES(1,?,?,?,?,?)",[("Barulho excessivo","Bloco B","Média","Em andamento","21/08/2026"),("Problema no portão","Entrada social","Alta","Aberta","21/08/2026")])
        c.executemany("INSERT INTO devices(condominium_id,name,type,manufacturer,location,status,last_seen) VALUES(1,?,?,?,?,?,?)",[("Portaria Facial","Reconhecimento facial","A configurar","Entrada principal","Online","agora"),("Controladora Portão","Controladora","A configurar","Garagem","Online","agora"),("Leitor de placa","LPR","A configurar","Garagem","Offline","2h atrás")])
        c.executemany("INSERT INTO financial_entries(condominium_id,description,kind,amount,category,created_at) VALUES(1,?,?,?,?,?)",[("Receitas administrativas","receita",24580.90,"Operacional","08/2026"),("Manutenção preventiva","despesa",6320.00,"Manutenção","08/2026"),("Fundo de reserva","receita",4250.00,"Reserva","08/2026")])
        con.commit()
    # Perfis e segundo condomínio sempre existem, inclusive em bancos já inicializados.
    c.execute("INSERT OR IGNORE INTO condominiums(id,company_id,name,status) VALUES(2,1,?,?)", ("Residencial Jardim das Flores", "Ativo"))
    profiles=[
        ("Perfil Deus","deus@heron.com","SUPER_ADMIN",None),
        ("Carlos Almeida","admin@jardimdasflores.com","SINDICO",2),
        ("Fernanda Lima","morador@jardimdasflores.com","MORADOR",2),
    ]
    c.executemany("INSERT OR IGNORE INTO users(name,email,password_hash,role,condominium_id) VALUES(?,?,?,?,?)",[(n,e,password("Heron@2026"),r,t) for n,e,r,t in profiles])
    if not c.execute("SELECT count(*) FROM common_areas WHERE condominium_id=1").fetchone()[0]:
        c.executemany("INSERT INTO common_areas(condominium_id,name,rules,opening_hours,status) VALUES(1,?,?,?,?)",[("Salão de Festas","Reserva antecipada","08:00–22:00","Ativo"),("Academia","Uso com identificação","05:00–23:00","Ativo")])
        c.executemany("INSERT INTO packages(condominium_id,recipient,unit,received_at,status,withdrawn_by) VALUES(1,?,?,?,?,?)",[("Maria Oliveira","Apto 302","24/08/2026","Aguardando retirada","")])
        c.executemany("INSERT INTO modules(condominium_id,name,status,details) VALUES(1,?,?,?)",[("Reservas","Ativo","Agenda de áreas comuns"),("Controle de acesso","Ativo","Integração preparada"),("CFTV","Em configuração","Aguardando credenciais do NVR")])
        c.executemany("INSERT INTO cameras(condominium_id,name,location,stream_url,status) VALUES(1,?,?,?,?)",[("Entrada principal","Portaria","","Online"),("Garagem","Estacionamento","","Offline")])
    con.commit()
    con.close()

class API(SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs): super().__init__(*args,directory=str(ROOT/"static"),**kwargs)
    def json(self, data, code=200):
        raw=json.dumps(data,ensure_ascii=False).encode(); self.send_response(code); self.send_header("Content-Type","application/json; charset=utf-8"); self.send_header("Content-Length",str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def body(self):
        try: return json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        except json.JSONDecodeError: return {}
    def user(self):
        return parse_token(self.headers.get("Authorization","").removeprefix("Bearer "))
    def audit(self,u,action,entity):
        con=db(); con.execute("INSERT INTO audit_log(condominium_id,user_id,action,entity,created_at) VALUES(?,?,?,?,datetime('now'))",(u.get("condominium_id"),u["id"],action,entity)); con.commit(); con.close()
    def tenant(self,u, table):
        if u["role"] in ("SUPER_ADMIN","ADMIN_EMPRESA") and not u.get("support"): return "", []
        return " WHERE condominium_id=?", [u["condominium_id"]]
    def auth(self):
        u=self.user()
        if not u: self.json({"detail":"Sessão inválida ou expirada."},401); return None
        return u
    def do_POST(self):
        p=urlparse(self.path).path; data=self.body()
        if p=="/api/auth/login":
            con=db(); user=con.execute("SELECT * FROM users WHERE email=? AND active=1",(data.get("email",""),)).fetchone(); con.close()
            if not user or not hmac.compare_digest(user["password_hash"],password(data.get("password",""))): return self.json({"detail":"E-mail ou senha inválidos."},401)
            out=dict(user); out.pop("password_hash"); return self.json({"token":token_for(out),"user":out})
        u=self.auth()
        if not u:return
        if p=="/api/support/impersonate":
            if u["role"] not in ("SUPER_ADMIN","ADMIN_EMPRESA"): return self.json({"detail":"Sem permissão."},403)
            target=data.get("condominium_id"); con=db(); name=con.execute("SELECT name FROM condominiums WHERE id=?",(target,)).fetchone(); con.close()
            if not name:return self.json({"detail":"Condomínio não encontrado"},404)
            session={**u,"condominium_id":target,"support":True}; self.audit(session,"IMPERSONATE",name["name"]); return self.json({"token":token_for(session),"condominium":name["name"]})
        if p=="/api/condominiums":
            if u["role"] not in ("SUPER_ADMIN","ADMIN_EMPRESA"): return self.json({"detail":"Somente o perfil Deus pode criar condomínios."},403)
            name=data.get("name","").strip()
            if len(name)<3:return self.json({"detail":"Informe o nome do condomínio."},422)
            con=db(); cur=con.execute("INSERT INTO condominiums(company_id,name,status) VALUES(1,?,?)",(name,data.get("status","Ativo"))); con.commit(); result=dict(con.execute("SELECT * FROM condominiums WHERE id=?",(cur.lastrowid,)).fetchone()); con.close(); self.audit(u,"CREATE","condominium"); return self.json(result,201)
        if p=="/api/users":
            if u["role"] not in ("SUPER_ADMIN","ADMIN_EMPRESA","SINDICO"): return self.json({"detail":"Sem permissão."},403)
            email=data.get("email","").strip().lower(); name=data.get("name","").strip(); role=data.get("role","MORADOR")
            condo=u["condominium_id"] or data.get("condominium_id")
            if not name or "@" not in email or role not in {"SINDICO","SUBSINDICO","CONSELHO","ADMINISTRADOR_CONDOMINIO","FUNCIONARIO","PORTARIA","MORADOR"}: return self.json({"detail":"Dados de perfil inválidos."},422)
            if not condo:return self.json({"detail":"Selecione um condomínio."},422)
            con=db()
            try:
                cur=con.execute("INSERT INTO users(name,email,password_hash,role,condominium_id) VALUES(?,?,?,?,?)",(name,email,password(data.get("password","Heron@2026")),role,condo)); con.commit(); result=dict(con.execute("SELECT id,name,email,role,condominium_id,active FROM users WHERE id=?",(cur.lastrowid,)).fetchone())
            except sqlite3.IntegrityError: con.close(); return self.json({"detail":"Este e-mail já está cadastrado."},409)
            con.close(); self.audit({**u,"condominium_id":condo},"CREATE","user"); return self.json(result,201)
        if p=="/api/device-connections":
            if u["role"] not in ("SUPER_ADMIN","ADMIN_EMPRESA","SINDICO"): return self.json({"detail":"Sem permissão."},403)
            host=data.get("host","").strip(); manufacturer=data.get("manufacturer","").upper(); device_id=data.get("device_id")
            try:
                if not ipaddress.ip_address(host).is_private: raise ValueError
            except ValueError: return self.json({"detail":"Informe um IP privado do dispositivo; nunca exponha equipamentos na internet."},422)
            if manufacturer not in ("INTELBRAS","CONTROL_ID") or not device_id:return self.json({"detail":"Selecione Intelbras ou Control iD e um dispositivo."},422)
            tenant=u["condominium_id"] or data.get("condominium_id")
            if not tenant:return self.json({"detail":"Selecione o condomínio."},422)
            con=db(); cur=con.execute("INSERT INTO device_connections(condominium_id,device_id,manufacturer,host,port,username,secret_ref,status) VALUES(?,?,?,?,?,?,?,?)",(tenant,device_id,manufacturer,host,int(data.get("port") or 80),data.get("username",""),data.get("secret_ref",""),"Configurado")); con.commit(); row=dict(con.execute("SELECT * FROM device_connections WHERE id=?",(cur.lastrowid,)).fetchone());con.close();self.audit({**u,"condominium_id":tenant},"CONFIGURE_DEVICE",str(device_id));return self.json(row,201)
        if p=="/api/facial/enroll":
            if u["role"] not in ("SUPER_ADMIN","ADMIN_EMPRESA","SINDICO"): return self.json({"detail":"Sem permissão para cadastro facial."},403)
            tenant=u["condominium_id"] or data.get("condominium_id"); device_id=data.get("device_id"); person=data.get("person","").strip(); manufacturer_user_id=str(data.get("manufacturer_user_id","")).strip()
            try: image=base64.b64decode(data.get("image_base64",""),validate=True)
            except Exception: return self.json({"detail":"Imagem facial inválida."},422)
            if not tenant or not device_id or not person or not manufacturer_user_id:return self.json({"detail":"Preencha pessoa, equipamento e ID no fabricante."},422)
            if len(image)>2*1024*1024:return self.json({"detail":"A imagem deve ter no máximo 2 MB."},422)
            if not (image.startswith(b"\xff\xd8\xff") or image.startswith(b"\x89PNG")):return self.json({"detail":"Envie uma imagem JPG ou PNG."},422)
            con=db(); cfg=con.execute("SELECT * FROM device_connections WHERE device_id=? AND condominium_id=? ORDER BY id DESC LIMIT 1",(device_id,tenant)).fetchone()
            if not cfg: con.close(); return self.json({"detail":"Configure primeiro a conexão desse dispositivo."},422)
            secret=os.environ.get("HERON_DEVICE_PASSWORD_"+str(device_id)); status="Pendente de sincronização"; result="Aguardando segredo técnico no agent local."
            if secret:
                try:
                    base=f"http://{cfg['host']}:{cfg['port']}"; adapter=IntelbrasAdapter(base,cfg['username'],secret) if cfg['manufacturer']=="INTELBRAS" else ControlIdAdapter(base,cfg['username'],secret); response=adapter.enroll_face(manufacturer_user_id,person,image) if cfg['manufacturer']=="INTELBRAS" else adapter.enroll_face(manufacturer_user_id,image); status="Sincronizado"; result=json.dumps(response,ensure_ascii=False)[:1000]
                except DeviceError as exc: status="Falha na sincronização"; result=str(exc)[:1000]
            cur=con.execute("INSERT INTO facial_enrollments(condominium_id,device_id,person,manufacturer_user_id,manufacturer,unit,tower,status,created_at,result) VALUES(?,?,?,?,?,?,?,?,datetime('now'),?)",(tenant,device_id,person,manufacturer_user_id,cfg['manufacturer'],data.get("unit",""),data.get("tower",""),status,result)); con.commit(); row=dict(con.execute("SELECT * FROM facial_enrollments WHERE id=?",(cur.lastrowid,)).fetchone()); con.close(); self.audit({**u,"condominium_id":tenant},"ENROLL_FACE",person); return self.json(row,201)
        if p=="/api/access-events":
            if u["role"] not in ("SUPER_ADMIN","ADMIN_EMPRESA","SINDICO","PORTARIA"): return self.json({"detail":"Sem permissão para registrar acesso."},403)
            tenant=u["condominium_id"] or data.get("condominium_id"); person=data.get("person","").strip(); credential=data.get("credential","Desconhecida"); result=data.get("result","Autorizado"); vehicle=data.get("vehicle","")
            if not tenant or not person:return self.json({"detail":"Informe condomínio e pessoa identificada."},422)
            con=db(); resident=con.execute("SELECT unit,tower FROM residents WHERE condominium_id=? AND lower(name)=lower(?) LIMIT 1",(tenant,person)).fetchone(); cred=con.execute("SELECT unit,tower FROM credentials WHERE condominium_id=? AND lower(person)=lower(?) LIMIT 1",(tenant,person)).fetchone(); unit=data.get("unit") or (resident["unit"] if resident else "") or (cred["unit"] if cred else ""); tower=data.get("tower") or (resident["tower"] if resident else "") or (cred["tower"] if cred else "")
            cur=con.execute("INSERT INTO access_events(condominium_id,person,device,credential,result,created_at,unit,tower,vehicle) VALUES(?,?,?,?,?,datetime('now'),?,?,?)",(tenant,person,data.get("device","Portaria"),credential,result,unit,tower,vehicle));
            if result.lower() in ("autorizado","entrada autorizada") and unit:
                what=("veículo "+vehicle) if vehicle else "credencial "+credential
                con.execute("INSERT INTO notifications(condominium_id,title,body,audience,status) VALUES(?,?,?,?,?)",(tenant,"Entrada registrada",f"{person} entrou no condomínio usando {what}.",f"Bloco {tower or '-'} · Apto {unit}","Não lida"))
            con.commit(); row=dict(con.execute("SELECT * FROM access_events WHERE id=?",(cur.lastrowid,)).fetchone());con.close();self.audit({**u,"condominium_id":tenant},"ACCESS_EVENT",person);return self.json({"event":row,"notified":bool(unit and result.lower() in ("autorizado","entrada autorizada"))},201)
        resource=p.removeprefix("/api/")
        if resource in RESOURCES:
            if u["role"]=="MORADOR" and resource not in ("reservations","tickets","occurrences","visitors","providers","dependents","suggestions"): return self.json({"detail":"Sem permissão."},403)
            allowed={k:v for k,v in data.items() if k in RESOURCE_FIELDS[resource]}
            if not allowed:return self.json({"detail":"Dados inválidos."},422)
            tenant = u["condominium_id"] or data.get("condominium_id")
            if not tenant:return self.json({"detail":"Selecione um condomínio."},422)
            cols=["condominium_id",*allowed]; vals=[tenant,*allowed.values()]; q=f"INSERT INTO {resource}({','.join(cols)}) VALUES({','.join('?'*len(cols))})"
            con=db(); cur=con.execute(q,vals); con.commit(); row=dict(con.execute(f"SELECT * FROM {resource} WHERE id=?",(cur.lastrowid,)).fetchone()); con.close(); self.audit({**u,"condominium_id":tenant},"CREATE",resource); return self.json(row,201)
        return self.json({"detail":"Rota não encontrada"},404)
    def do_GET(self):
        p=urlparse(self.path).path
        if not p.startswith("/api/"): return super().do_GET()
        u=self.auth()
        if not u:return
        con=db()
        if p=="/api/me":
            r=con.execute("SELECT id,name,email,role,condominium_id FROM users WHERE id=?",(u["id"],)).fetchone(); con.close(); return self.json(dict(r))
        if p=="/api/condominiums":
            if u["role"] not in ("SUPER_ADMIN","ADMIN_EMPRESA"): con.close(); return self.json({"detail":"Sem permissão."},403)
            result=rows(con.execute("SELECT * FROM condominiums")); con.close(); return self.json(result)
        if p=="/api/users":
            if u["role"] not in ("SUPER_ADMIN","ADMIN_EMPRESA","SINDICO"): con.close(); return self.json({"detail":"Sem permissão."},403)
            where,args=self.tenant(u,"users"); result=rows(con.execute("SELECT id,name,email,role,condominium_id,active FROM users"+where+" ORDER BY name",args)); con.close(); return self.json(result)
        if p=="/api/dashboard":
            where,args=self.tenant(u,"");
            if not where: where=" WHERE 1=1"; args=[]
            def count(t): return con.execute(f"SELECT count(*) FROM {t}"+where,args).fetchone()[0]
            fin=con.execute("SELECT COALESCE(SUM(CASE WHEN kind='receita' THEN amount ELSE -amount END),0) s FROM financial_entries"+where,args).fetchone()["s"]
            result={"kpis":{"units":count("units"),"residents":count("residents"),"vehicles":count("vehicles"),"tickets":count("tickets"),"devices":count("devices"),"balance":fin},"announcements":rows(con.execute("SELECT * FROM announcements"+where+" ORDER BY id DESC LIMIT 4",args)),"tickets":rows(con.execute("SELECT * FROM tickets"+where+" ORDER BY id DESC LIMIT 4",args)),"reservations":rows(con.execute("SELECT * FROM reservations"+where+" ORDER BY id DESC LIMIT 4",args))}; con.close(); return self.json(result)
        if p in ("/api/device-connections","/api/facial-enrollments"):
            table={"/api/device-connections":"device_connections","/api/facial-enrollments":"facial_enrollments"}[p]; where,args=self.tenant(u,table); result=rows(con.execute(f"SELECT * FROM {table}"+where+" ORDER BY id DESC",args)); con.close(); return self.json(result)
        resource=p.removeprefix("/api/")
        if resource in RESOURCES | {"financial_entries","access_events","audit_log"}:
            if u["role"]=="MORADOR" and resource in ("devices","audit_log","access_events"): con.close(); return self.json({"detail":"Sem permissão."},403)
            where,args=self.tenant(u,resource); result=rows(con.execute(f"SELECT * FROM {resource}"+where+" ORDER BY id DESC",args)); con.close(); return self.json(result)
        con.close(); return self.json({"detail":"Rota não encontrada"},404)
    def do_PUT(self):
        u=self.auth()
        if not u:return
        parts=urlparse(self.path).path.removeprefix("/api/").split("/")
        if len(parts)!=2 or parts[0] not in RESOURCES or not parts[1].isdigit(): return self.json({"detail":"Rota não encontrada"},404)
        data=self.body(); allowed={k:v for k,v in data.items() if k in RESOURCE_FIELDS[parts[0]]}
        if not allowed:return self.json({"detail":"Dados inválidos."},422)
        where,args=self.tenant(u,parts[0]); scope=where.replace(" WHERE "," AND "); con=db(); cur=con.execute(f"UPDATE {parts[0]} SET "+','.join(f"{k}=?" for k in allowed)+f" WHERE id=?"+scope,[*allowed.values(),int(parts[1]),*args]); con.commit(); con.close()
        if not cur.rowcount:return self.json({"detail":"Registro não encontrado."},404)
        self.audit(u,"UPDATE",parts[0]); return self.json({"updated":True})
    def do_DELETE(self):
        u=self.auth()
        if not u:return
        parts=urlparse(self.path).path.removeprefix("/api/").split("/")
        if len(parts)!=2 or parts[0] not in RESOURCES or not parts[1].isdigit(): return self.json({"detail":"Rota não encontrada"},404)
        if u["role"] in ("MORADOR","PORTARIA"): return self.json({"detail":"Sem permissão."},403)
        where,args=self.tenant(u,parts[0]); scope=where.replace(" WHERE "," AND "); con=db(); cur=con.execute(f"DELETE FROM {parts[0]} WHERE id=?"+scope,[int(parts[1]),*args]); con.commit(); con.close()
        if not cur.rowcount:return self.json({"detail":"Registro não encontrado."},404)
        self.audit(u,"DELETE",parts[0]); return self.json({"deleted":True})

if __name__ == "__main__":
    seed(); print("Heron Gestão em http://127.0.0.1:8000"); ThreadingHTTPServer(("127.0.0.1",8000),API).serve_forever()
