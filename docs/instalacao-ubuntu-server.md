# Instalação automática no Ubuntu Server

O ORI SIEM possui um instalador idempotente para **Ubuntu Server** e Debian:
[`install.sh`](../install.sh). Ele prepara o dashboard operacional, usuário de
serviço, diretórios, permissões, unidades `systemd`, healthcheck periódico,
backup, upgrade e desinstalação.

> **Estado do produto:** MVP em desenvolvimento. O dashboard atual é estático e
> usa dados sintéticos. Não exponha dados reais de clientes sem concluir os
> gates de segurança, privacidade/LGPD, autenticação, TLS e operação.

## Requisitos

- Ubuntu Server ou Debian com `systemd`;
- acesso `sudo`/root;
- Python 3.11+ disponível nos repositórios da distribuição;
- acesso aos repositórios APT para instalar dependências;
- para Docker/Podman, permissão para instalar e executar o runtime escolhido.

O instalador não cria senhas, tokens ou segredos padrão.

## Revisar antes de instalar (dry-run)

O modo `--dry-run` não altera o host e não exige root:

```bash
./install.sh install --dry-run --mode lab --yes
./install.sh install --dry-run --mode production --runtime docker --yes
./install.sh install --dry-run --mode production --runtime podman \
  --enable-ufw --ufw-source 192.168.1.0/24 --yes
```

## Instalação de laboratório

Por padrão, o dashboard escuta somente em `127.0.0.1:8080`:

```bash
sudo ./install.sh install --mode lab --yes
sudo ./install.sh healthcheck
```

Acesse localmente ou por túnel SSH:

```bash
ssh -L 8080:127.0.0.1:8080 usuario@servidor
# Navegador local: http://127.0.0.1:8080/
```

## Produção recomendada

Mantenha o ORI SIEM em `127.0.0.1` e publique somente por proxy reverso HTTPS
(Nginx, Caddy ou Apache), com certificado válido, autenticação forte/MFA,
rate limiting, logs de acesso e regras de rede restritas.

Instalação nativa:

```bash
sudo ./install.sh install --mode production \
  --runtime native --bind 127.0.0.1 --port 8080 --yes
```

Docker:

```bash
sudo ./install.sh install --mode production \
  --runtime docker --bind 127.0.0.1 --port 8080 --yes
```

Podman:

```bash
sudo ./install.sh install --mode production \
  --runtime podman --bind 127.0.0.1 --port 8080 --yes
```

Se for indispensável escutar fora de `localhost` sem proxy, o instalador exige
confirmação consciente e recomenda UFW restrito por origem:

```bash
sudo ./install.sh install --mode production --bind 0.0.0.0 --port 8080 \
  --enable-ufw --ufw-source 192.168.1.0/24 \
  --acknowledge-no-tls --yes
```

Isso **não** adiciona TLS nem autenticação ao dashboard. Não use essa forma na
internet pública.

## O que é criado

| Caminho | Finalidade | Permissão típica |
|---|---|---:|
| `/opt/ori-siem/app` | código e dashboard instalados | `0750` |
| `/opt/ori-siem/venv` | ambiente Python nativo | `0750` |
| `/opt/ori-siem/compose.yml` | Compose para Docker/Podman | `0640` |
| `/etc/ori-siem/ori-siem.env` | configuração local sem segredo padrão | `0640` |
| `/var/lib/ori-siem` | dados persistentes | `0750` |
| `/var/log/ori-siem` | logs da aplicação | `0750` |
| `/var/backups/ori-siem` | backups locais | `0700` |
| `/etc/systemd/system/ori-siem.service` | serviço principal | `0644` |
| `/etc/systemd/system/ori-siem-healthcheck.timer` | healthcheck a cada 5 min | `0644` |

O usuário de sistema `ori-siem` não possui shell de login. No modo nativo, o
serviço roda como esse usuário com hardening do `systemd`. Em contêiner, o
processo interno também usa o UID/GID de `ori-siem`, filesystem somente leitura,
`cap_drop: ALL` e `no-new-privileges`.

## Operação

```bash
sudo systemctl status ori-siem.service
sudo systemctl restart ori-siem.service
sudo journalctl -u ori-siem.service -n 100 --no-pager
sudo systemctl status ori-siem-healthcheck.timer
sudo ./install.sh status
sudo ./install.sh healthcheck
```

O healthcheck verifica serviço, arquivos do dashboard, importação do pacote
Python quando o venv existe e resposta HTTP local.

## Upgrade idempotente

Atualize o checkout para a versão desejada e execute novamente. Antes de
sincronizar o código, o instalador cria backup se já houver instalação:

```bash
git pull --ff-only
sudo ./install.sh upgrade --mode production --runtime native --yes
sudo ./install.sh healthcheck
```

Configuração gerenciada é atualizada sem apagar linhas extras do administrador.
Dados em `/var/lib/ori-siem` e logs em `/var/log/ori-siem` são preservados.

## Backup

```bash
sudo ./install.sh backup --yes
sudo ls -lh /var/backups/ori-siem/
```

O arquivo `.tar.gz` contém app, configuração, dados e logs, sem o venv.
Copie backups para fora do servidor, cifre em repouso e teste restauração em
ambiente isolado. Backup local no mesmo disco não protege contra perda do host.

## UFW opcional

O instalador só cria regra quando `--enable-ufw` e `--ufw-source CIDR` são
informados. Ele não abre a porta para qualquer origem e não ativa o UFW
automaticamente:

```bash
sudo ufw status verbose
# Ative somente após revisar SSH e demais regras:
sudo ufw enable
```

## Desinstalação

Preservando configuração, dados, logs e backups:

```bash
sudo ./install.sh uninstall --yes
```

Removendo também dados, configuração, backups e usuário/grupo:

```bash
sudo ./install.sh uninstall --purge --yes
```

Para remover a regra UFW criada, informe a mesma origem:

```bash
sudo ./install.sh uninstall \
  --enable-ufw --ufw-source 192.168.1.0/24 --yes
```

## Solução de problemas

```bash
sudo systemctl status ori-siem.service --no-pager
sudo journalctl -u ori-siem.service -b --no-pager
sudo ss -ltnp | grep 8080
sudo ./install.sh healthcheck
```

- **Porta ocupada:** escolha outra com `--port`.
- **Docker sem permissão/socket:** verifique `systemctl status docker`.
- **Podman Compose ausente:** confirme o pacote `podman-compose` da distribuição.
- **Dashboard inacessível remotamente:** por padrão ele escuta só em
  `127.0.0.1`; use túnel SSH ou proxy reverso HTTPS.
- **Healthcheck HTTP falhou:** confira bind/porta em
  `/etc/ori-siem/ori-siem.env` e os logs do serviço.
