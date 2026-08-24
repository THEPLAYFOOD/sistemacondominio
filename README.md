# Heron Gestão Condominial

Base full-stack para a plataforma Heron. O backend é Python puro (sem dependências externas), com SQLite, autenticação por token assinado, RBAC e filtro obrigatório por condomínio. O frontend é React e é servido pelo próprio backend.

## Executar

```powershell
& 'C:\Users\gabri\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' server.py
```

Acesse `http://127.0.0.1:8000`.

Credenciais de demonstração:

| Perfil | E-mail | Senha |
|---|---|---|
| Administração Send High Tech | superadmin@sendhightech.com | Heron@2026 |
| Deus / Central Heron | deus@heron.com | Heron@2026 |
| Administração do condomínio | admin@reservadasgarcas.com | Heron@2026 |
| Morador | morador@reservadasgarcas.com | Heron@2026 |
| Administração Jardim das Flores | admin@jardimdasflores.com | Heron@2026 |
| Morador Jardim das Flores | morador@jardimdasflores.com | Heron@2026 |

## Arquitetura

```text
static/ (React UI) -> /api -> server.py (Python HTTP API) -> SQLite
                                      ├── RBAC + tenant guard
                                      ├── audit log
                                      └── AccessDeviceAdapter (contrato de integrações)
```

Toda consulta de domínio do condomínio passa por `tenant_where`; IDs recebidos do cliente não determinam o condomínio. O painel corporativo pode entrar em modo de suporte, deixando uma trilha de auditoria.

## Cobertura atual

- Login, logout, perfis e sessão expirada.
- Painéis corporativo, administrativo e do morador com dados reais da API.
- Ambientes separados por menu/permissão: Morador, Administração do Condomínio e Deus/Empresa.
- CRUD para moradores, unidades, veículos, dependentes, visitantes, prestadores, encomendas, áreas comuns, reservas, chamados, ocorrências, comunicados, assembleias, documentos, funcionários, contratos, manutenção, obras, câmeras, dispositivos, credenciais, regras de acesso, notificações, suporte, integrações e módulos.
- Transparência financeira sem qualquer funcionalidade de cobrança ou pagamento.
- Eventos de acesso, notificações e auditoria.
- Camada de adapters para dispositivos físicos; não simula fabricante nem armazena biometria.

## Controle facial: Intelbras e Control iD

O menu **Conectar Dispositivo** registra IP privado, porta, usuário técnico e referência a um segredo — nunca a senha. O menu **Cadastro Facial** envia JPG/PNG diretamente ao terminal configurado e registra somente a auditoria/resultado, não a foto.

- Intelbras: API CGI com autenticação Digest; criação de usuário e cadastro facial são operações separadas.
- Control iD: API REST com sessão; o cadastro facial usa `user_set_image.fcgi`.

Para ativar um dispositivo no ambiente local, a senha técnica é disponibilizada somente no processo/agent que alcança a rede do condomínio usando a variável `HERON_DEVICE_PASSWORD_<ID_DO_DISPOSITIVO>`. Em produção isso deve ser substituído por um cofre de segredos e um agent/VPN por condomínio.

Para produção: mover o segredo para cofre, trocar SQLite por PostgreSQL, usar migrations, HTTPS, cookies HttpOnly/rotação de token, storage de anexos, fila/worker e WebSocket/SSE para eventos de acesso.
