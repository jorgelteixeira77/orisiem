# Feeds CTI e vulnerabilidades

## Princípio

Conector é nosso; dado é de quem publica. Todo feed deve registrar fonte, licença/termos, proveniência, confiança, TTL, data de coleta e política de redistribuição. Feed restrito não deve ser redistribuído nem usado para treinar IA sem autorização.

## Prioridade CTI

### P0 — base aberta e interoperável

- STIX/TAXII
- MISP
- OpenCTI
- abuse.ch ThreatFox, URLhaus, Feodo Tracker e SSLBL
- Emerging Threats Open
- Sigma
- AbuseIPDB
- CERT.br e fontes governamentais aplicáveis
- MITRE ATT&CK, CAPEC e CWE

### P1 — BYOK ou termos específicos

- VirusTotal com chave/contrato do cliente
- AlienVault OTX conforme termos vigentes
- MalwareBazaar
- Snort rules
- YARA/YARA-X
- GreyNoise, Shodan/Censys e urlscan conforme contrato

## Prioridade de vulnerabilidades

- CISA KEV
- EPSS
- CVE/NVD
- OSV
- GitHub Advisory Database
- CWE/CAPEC
- Exploit-DB e outras fontes somente com licença compatível

## Score de risco

A priorização combina:

1. exploração conhecida (KEV);
2. contexto de exploração e urgência;
3. EPSS;
4. CVSS;
5. exposição à internet;
6. criticidade do ativo e do negócio;
7. compensações existentes.

O score deve ser explicável na interface: o analista precisa ver por que um item subiu na fila.

## Governança

- Deduplicar IOCs por tipo e valor normalizado.
- Aplicar decaimento de confiança e expiração por tipo.
- Allowlist deve vencer IOC para ativos conhecidos-bons.
- Registrar falso positivo e feedback do analista.
- Respeitar rate limits e cache.
- Segredos somente em cofre/variáveis de ambiente, nunca no repositório.
- Conectores reais só após aprovação, teste de licença e revisão de privacidade.
