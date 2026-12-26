#!/usr/bin/env python3
"""Gera workflows n8n importáveis do ORI SIEM (originais, sem credenciais).

Uso: python3 scripts/generate_n8n_workflows.py [--check]
Segredos nunca são embutidos: use variáveis de ambiente no n8n
(ORI_API_URL, ORI_API_TOKEN, ORI_WEBHOOK_SECRET, ORI_NOTIFY_URL...).
"""
import json, sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "automations" / "n8n" / "workflows"
API = "={{ $env.ORI_API_URL }}"
AUTH = {"name": "Authorization", "value": "=Bearer {{ $env.ORI_API_TOKEN }}"}

def node(name, typ, x, params=None, tv=1):
    return {"parameters": params or {}, "name": name, "type": typ,
            "typeVersion": tv, "position": [x, 300]}

def webhook(name, path, x=0):
    return node(name, "n8n-nodes-base.webhook", x,
                {"httpMethod": "POST", "path": path, "responseMode": "responseNode",
                 "options": {}}, 2)

def schedule(name, cron, x=0):
    return node(name, "n8n-nodes-base.scheduleTrigger", x,
                {"rule": {"interval": [{"field": "cronExpression", "expression": cron}]}}, 1.2)

def http(name, method, url, x, body=None):
    p = {"method": method, "url": url, "sendHeaders": True,
          "headerParameters": {"parameters": [AUTH,
              {"name": "Content-Type", "value": "application/json"}]},
          "options": {"timeout": 30000}}
    if body:
        p.update({"sendBody": True, "contentType": "json",
                  "specifyBody": "json", "jsonBody": body})
    return node(name, "n8n-nodes-base.httpRequest", x, p, 4.2)

def code(name, js, x):
    return node(name, "n8n-nodes-base.code", x, {"jsCode": js}, 2)

def ifnode(name, cond, x):
    return node(name, "n8n-nodes-base.if", x,
                {"conditions": {"options": {"caseSensitive": True, "typeValidation": "loose"},
                 "conditions": [{"leftValue": cond, "rightValue": True,
                                 "operator": {"type": "boolean", "operation": "true"}}],
                 "combinator": "and"}, "options": {}}, 2)

def respond(name, x):
    return node(name, "n8n-nodes-base.respondToWebhook", x,
                {"respondWith": "json", "responseBody": "={{ JSON.stringify($json) }}"}, 1.1)

def wait_approval(name, x):
    # Wait com retomada por webhook: link de aprovação enviado ao aprovador.
    return node(name, "n8n-nodes-base.wait", x,
                {"resume": "webhook", "options": {"webhookSuffix": "aprovacao"}}, 1.1)

def sticky(name, text, x=0):
    return node(name, "n8n-nodes-base.stickyNote", x,
                {"content": text, "height": 160, "width": 320}, 1)

def wf(name, nodes, edges, note):
    conns = {}
    for src, dst, out in edges:
        conns.setdefault(src, {}).setdefault("main", [])
        while len(conns[src]["main"]) <= out:
            conns[src]["main"].append([])
        conns[src]["main"][out].append({"node": dst, "type": "main", "index": 0})
    return {"name": name, "nodes": [sticky("Nota", note, -260)] + nodes,
            "connections": conns, "active": False,
            "settings": {"executionOrder": "v1", "saveDataErrorExecution": "all"},
            "pinData": {}, "meta": {"templateCredsSetupCompleted": False},
            "tags": [{"name": "ori-siem"}]}

VALIDATE = ("// Valida envelope multi-tenant; rejeita sem tenant_id\n"
            "const b=$input.first().json.body||$input.first().json;\n"
            "if(!b.tenant_id) throw new Error('tenant_id obrigatorio');\n"
            "return [{json:{tenant_id:b.tenant_id,environment:b.environment||'prod',"
            "received_at:new Date().toISOString(),payload:b}}];")
NOTIFY = ("={{ $env.ORI_NOTIFY_URL }}")

def simple_webhook(slug, title, endpoint, note):
    n = [webhook("Webhook", f"ori-{slug}"), code("Validar tenant", VALIDATE, 220),
         http("Enviar ao ORI SIEM", "POST", f"{API}{endpoint}", 440,
              "={{ JSON.stringify($json) }}"), respond("Responder", 660)]
    e = [("Webhook", "Validar tenant", 0), ("Validar tenant", "Enviar ao ORI SIEM", 0),
         ("Enviar ao ORI SIEM", "Responder", 0)]
    return slug, wf(title, n, e, note)

def simple_schedule(slug, title, cron, endpoint, note, method="POST"):
    n = [schedule("Agendamento", cron),
         http("Chamar ORI SIEM", method, f"{API}{endpoint}", 220,
              "={{ JSON.stringify({trigger:'schedule',at:new Date().toISOString()}) }}" if method == "POST" else None),
         code("Resumir resultado",
              "const j=$input.first().json;return [{json:{ok:true,at:new Date().toISOString(),resumo:j}}];", 440)]
    e = [("Agendamento", "Chamar ORI SIEM", 0), ("Chamar ORI SIEM", "Resumir resultado", 0)]
    return slug, wf(title, n, e, note)

def build():
    items = []
    items.append(simple_webhook("01-ingestao-logs", "ORI 01 - Ingestao de logs",
        "/api/v1/ingest", "Webhook de logs (qualquer formato). Proteja com HMAC/reverse proxy; token via ORI_API_TOKEN."))
    items.append(simple_schedule("02-cti-feeds", "ORI 02 - CTI feeds (MISP/OpenCTI/abuse.ch)",
        "0 */2 * * *", "/api/v1/cti/sync", "Sincroniza feeds CTI respeitando licenca/TTL/confianca configurados no ORI SIEM."))
    items.append(simple_schedule("03-vulnerabilidades-kev-epss", "ORI 03 - Vulnerabilidades KEV/EPSS/NVD/OSV",
        "30 3 * * *", "/api/v1/vuln/sync", "Atualiza KEV, EPSS, NVD, OSV e GitHub Advisory; priorizacao no ORI SIEM."))
    items.append(simple_webhook("04-alertas-triagem", "ORI 04 - Triagem de alertas",
        "/api/v1/alerts/triage", "Recebe alerta, valida tenant e envia para triagem/priorizacao."))
    # SOAR com aprovação humana obrigatória
    n = [webhook("Solicitar acao SOAR", "ori-soar"),
         code("Validar tenant", VALIDATE, 220),
         http("Registrar solicitacao (dry-run)", "POST", f"{API}/api/v1/soar/requests", 440,
              "={{ JSON.stringify({...$json, dry_run:true}) }}"),
         http("Pedir aprovacao humana", "POST", NOTIFY, 660,
              "={{ JSON.stringify({tipo:'aprovacao_soar',detalhe:$json,retomar:$execution.resumeUrl}) }}"),
         wait_approval("Aguardar aprovacao humana", 880),
         ifnode("Aprovado?", "={{ ($json.query?.aprovado ?? $json.body?.aprovado) === 'sim' }}", 1100),
         http("Executar acao aprovada", "POST", f"{API}/api/v1/soar/execute", 1320,
              "={{ JSON.stringify($json) }}"),
         http("Auditar recusa", "POST", f"{API}/api/v1/audit", 1320,
              "={{ JSON.stringify({evento:'soar_recusado',detalhe:$json}) }}"),
         respond("Responder", 1540)]
    # audit node y offset
    n[7]["position"] = [1320, 520]
    e = [("Solicitar acao SOAR", "Validar tenant", 0), ("Validar tenant", "Registrar solicitacao (dry-run)", 0),
         ("Registrar solicitacao (dry-run)", "Pedir aprovacao humana", 0),
         ("Pedir aprovacao humana", "Aguardar aprovacao humana", 0),
         ("Aguardar aprovacao humana", "Aprovado?", 0), ("Aprovado?", "Executar acao aprovada", 0),
         ("Aprovado?", "Auditar recusa", 1), ("Executar acao aprovada", "Responder", 0)]
    items.append(("05-soar-aprovacao-humana",
        wf("ORI 05 - SOAR com aprovacao humana", n, e,
           "Acoes destrutivas: dry-run + aprovacao humana obrigatoria via link de retomada (aprovado=sim). Sem aprovacao, nada executa e a recusa e auditada.")))
    items.append(simple_webhook("06-tickets", "ORI 06 - Tickets/ITSM",
        "/api/v1/tickets", "Abre/atualiza ticket a partir de caso do SOC (integracao ITSM configurada no ORI)."))
    items.append(simple_webhook("07-notificacoes", "ORI 07 - Notificacoes",
        "/api/v1/notify", "Roteia notificacoes (e-mail/chat/SMS) conforme severidade e tenant."))
    items.append(simple_schedule("08-dashboards-refresh", "ORI 08 - Dashboards refresh",
        "*/15 * * * *", "/api/v1/dashboards/refresh", "Atualiza agregacoes dos dashboards operacionais/executivos."))
    items.append(simple_schedule("09-backup", "ORI 09 - Backup",
        "0 2 * * *", "/api/v1/backup/run", "Backup diario; verifique retencao e teste de restore."))
    items.append(simple_schedule("10-healthcheck", "ORI 10 - Healthcheck",
        "*/5 * * * *", "/healthz", "Healthcheck a cada 5 min; alerta se falhar (configure Error Workflow).", "GET"))
    items.append(simple_schedule("11-qualidade-testes", "ORI 11 - Qualidade e testes",
        "0 6 * * 1-5", "/api/v1/quality/run", "Dispara suite de qualidade/testes e registra resultado."))
    items.append(simple_webhook("12-github-ci", "ORI 12 - GitHub CI",
        "/api/v1/ci/github", "Recebe webhook do GitHub Actions (valide assinatura no proxy) e registra status."))
    items.append(simple_webhook("13-gitlab-ci", "ORI 13 - GitLab CI",
        "/api/v1/ci/gitlab", "Recebe webhook do GitLab CI (token secreto no header) e registra status."))
    items.append(simple_schedule("14-cloud-custos", "ORI 14 - Cloud custos/FinOps",
        "0 7 * * *", "/api/v1/cloud/costs", "Coleta custos cloud e alerta desvio de orcamento."))
    items.append(simple_schedule("15-cloud-saude", "ORI 15 - Cloud saude",
        "*/10 * * * *", "/api/v1/cloud/health", "Saude de VM/servicos cloud do lab/producao.", "GET"))
    items.append(simple_schedule("16-relatorio-executivo", "ORI 16 - Relatorio executivo semanal",
        "0 8 * * 1", "/api/v1/reports/executive", "Relatorio executivo semanal por tenant."))
    items.append(simple_schedule("17-relatorio-sla-mttr", "ORI 17 - Relatorio SLA/MTTR",
        "0 8 * * *", "/api/v1/reports/sla", "SLA, MTTD e MTTR diarios."))
    items.append(simple_webhook("18-identidade-ueba", "ORI 18 - Identidade/UEBA",
        "/api/v1/identity/events", "Eventos IAM/UEBA (login, MFA, privilegio) para correlacao."))
    items.append(simple_webhook("19-ativos-asm", "ORI 19 - Ativos/ASM",
        "/api/v1/assets/sync", "Sincroniza ativos e superficie de ataque (ASM)."))
    items.append(simple_webhook("20-endpoint-edr", "ORI 20 - Endpoint/EDR",
        "/api/v1/edr/events", "Alertas EDR normalizados para o caso unico."))
    items.append(simple_webhook("21-rede-ndr", "ORI 21 - Rede/NDR",
        "/api/v1/ndr/events", "Eventos NDR/Zeek/Suricata para correlacao."))
    items.append(simple_webhook("22-cloud-cspm", "ORI 22 - Cloud CSPM/CNAPP",
        "/api/v1/cloud/findings", "Achados CSPM/CNAPP/Kubernetes."))
    items.append(simple_webhook("23-ot-ics", "ORI 23 - OT/ICS (passivo)",
        "/api/v1/ot/events", "Eventos OT passivos; nenhuma acao automatica em OT."))
    items.append(simple_schedule("24-compliance-lgpd-iso", "ORI 24 - Compliance LGPD/ISO",
        "0 9 1 * *", "/api/v1/compliance/report", "Evidencias mensais LGPD/ISO 27001."))
    items.append(simple_webhook("25-casos-dfir", "ORI 25 - Casos/DFIR",
        "/api/v1/cases", "Abre/atualiza caso DFIR com evidencias e linha do tempo."))
    items.append(simple_schedule("26-retencao-arquivamento", "ORI 26 - Retencao e arquivamento",
        "30 1 * * *", "/api/v1/retention/run", "Retencao hot/warm/cold e arquivamento WORM."))
    return items

def main():
    check = "--check" in sys.argv
    OUT.mkdir(parents=True, exist_ok=True)
    for slug, data in build():
        path = OUT / f"{slug}.json"
        text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        if check:
            if not path.exists() or path.read_text() != text:
                print(f"desatualizado: {path.name}"); return 1
        else:
            path.write_text(text)
    print(f"{len(build())} workflows n8n {'ok' if check else 'gerados'} em {OUT}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
