# Infraestrutura, Topologia e Migração Controlada

**Projeto:** CoreLab — Console Integrado de Serviços de Rede  
**Autor:** Samuel Herick Rocha Batista Alves — IFCE Campus Acopiara

---

## 1. Inventário Real do Ambiente

### 1.1 Host Físico
| Componente | Especificação |
|---|---|
| Sistema Operacional | Windows 11 |
| Processador | Intel Core i5-13420H (8 núcleos / 12 threads) |
| Memória RAM | 16 GB DDR5 5200 MHz |
| Armazenamento Interno | SSD NVMe 512 GB |
| Armazenamento Externo | SSD SATA externo Kingston 1 TB (armazenamento de VMs e clones VDI) |
| Hipervisor | Oracle VirtualBox (`VBoxManage.exe`) |
| Serviço local VDI | `vdi_agente/vdi_agente.ps1` (Windows PowerShell 5.1) em `192.168.56.1:8780` |

### 1.2 Máquinas Virtuais
| Máquina | SO / Papel | Interfaces e Redes | Endereçamento | Observações |
|---|---|---|---|---|
| **Debian 13** | Debian 13.6 — Servidor principal e host do CoreLab | `enp0s3` (NAT)<br>`enp0s8` (Rede Interna `lab`)<br>`enp0s9` (Host-Only) | `10.0.2.15/24` (DHCP NAT)<br>`192.168.100.10/24` (Estático)<br>`192.168.56.10/24` (Estático) | Multihomed; rota default apenas na NAT (`10.0.2.2`); não atua como roteador da rede `lab`. |
| **Ubuntu Desktop** | Cliente da LAN experimental | `enp0s3` (Rede Interna `lab`) | `192.168.100.20/24` (via reserva DHCP Kea para MAC `08:00:27:07:1a:ec`) | Acessa o CoreLab via navegador (HTTPS) e valida DNS, DHCP, FTP, HTTP, E-mail, SSH, NetFlow e RDP. |
| **`BASE-LINUX-v1`** | Imagem-base Linux para VDI | Rede Interna `lab` | Permanece **desligada** (`poweroff`) | Nunca alterada diretamente; clonada sob demanda com prefixo `VDI-LAB-` e novo MAC (`--macaddress1 auto`). |
| **`VDI-LAB-*`** | Instâncias de desktop virtual sob demanda | Rede Interna `lab` (`--nic1 intnet --intnet1 lab`) | Obtido dinamicamente via Kea DHCPv4 (`192.168.100.100–150`) | Provisionadas no SSD externo em modo `headless`; acesso remoto via RDP/xrdp (`:3389`). |

---

## 2. Diagrama de Topologia

```mermaid
flowchart LR
    subgraph HOST["Host Fisico Windows 11 (VirtualBox)"]
        VDIAG["Agente VDI (PowerShell 5.1)<br/>192.168.56.1:8780"]
        BASE["Imagem Base Desligada<br/>BASE-LINUX-v1"]
        CLONE["Instancia VDI Sob Demanda<br/>VDI-LAB-* (RDP :3389)"]
        VDIAG -->|"VBoxManage clone/start/stop"| CLONE
        BASE -.->|"Clonagem limpa"| CLONE
    end

    subgraph NET_NAT["Rede NAT VirtualBox (10.0.2.0/24)"]
        INET["Internet (somente pacotes apt)"]
    end

    subgraph NET_HO["Rede Host-Only Isolada (192.168.56.0/24)"]
        LINK_HO["Canal Backend-Agente VDI"]
    end

    subgraph DEB["VM Debian 13.6 (Servidor Multihomed)"]
        CORE["CoreLab Django/Gunicorn<br/>HTTPS 192.168.100.10:8000"]
        AGLOC["Micro-Agente Local<br/>127.0.0.1:8765 (Bearer)"]
        SRVS["Apache :80 | vsftpd :21<br/>Postfix :25 | Dovecot :143 | SSH :22<br/>BIND 9 :53 | Kea :67 | NetFlow :2055"]
        CORE -->|"HTTP Loopback"| AGLOC
        AGLOC -->|"systemctl / validadores"| SRVS
    end

    subgraph NET_LAB["Rede Interna Isolada lab (192.168.100.0/24)"]
        UBU["VM Ubuntu Desktop (Cliente)<br/>192.168.100.20 (Reserva DHCP)"]
    end

    DEB <-->|"enp0s3 (10.0.2.15)"| NET_NAT
    CORE <-->|"enp0s9 (192.168.56.10)"| LINK_HO
    LINK_HO <-->|"192.168.56.1:8780 (Bearer)"| VDIAG
    UBU <-->|"HTTPS :8000 / HTTP / DNS / DHCP / RDP"| DEB
    UBU <-->|"RDP :3389 na rede lab"| CLONE
```

---

## 3. Tabela Completa de Serviços, Versões e Portas

| Serviço | Software / Versão Validada | Porta / Protocolo | Escuta / Escopo | Função no Ambiente |
|---|---|---|---|---|
| **Web / Site** | Apache `2.4.68` | `80/TCP` | `*:80` (acesso restrito à LAN em `/arquivos/`) | Site institucional da N1 e publicação automática de `/srv/portal/arquivos` (somente leitura via grupo `portal`). |
| **FTP** | vsftpd | `21/TCP` + `30000–30010/TCP` | `192.168.100.10` | Upload/download FTP passivo (`local_root=/srv/portal`, chroot, `ftpuser`). |
| **SMTP** | Postfix | `25/TCP` | `127.0.0.1`, `192.168.100.10` | Entrega interna no domínio `empresa.test` em formato `Maildir/`. |
| **IMAP** | Dovecot `2.4.1-4` | `143/TCP` | `127.0.0.1`, `192.168.100.10` | Consulta de caixas e gravação persistente da pasta Enviados (sintaxe Dovecot 2.4). |
| **SSH** | OpenSSH | `22/TCP` | `0.0.0.0:22` | Administração remota por chave (`administrador`) e conta técnica `consolesvc` restrita a `ForceCommand /usr/local/sbin/console-gateway` e drop-in `20-console-params.conf`. |
| **DNS** | BIND `9.20` (`named`) | `53/TCP`, `53/UDP` | `127.0.0.1`, `192.168.100.10` | Resolução autoritativa interna (`empresa.test` e reversa `100.168.192.in-addr.arpa`) + recursão restrita a `192.168.100.0/24`. |
| **DHCPv4** | Kea DHCPv4 `2.6.3` (`kea-dhcp4-server`) | `67/UDP` | Exclusivamente `enp0s8` | Pool dinâmico `192.168.100.100–150`, reserva `192.168.100.20` para Ubuntu, entrega DNS `192.168.100.10`, sem anunciar gateway. |
| **NetFlow (Opção 25)** | `softflowd` + `nfcapd` / `nfdump 1.7.x` | `2055/UDP` | `192.168.100.10:2055` (`enp0s8`) | Exportação e coleta de fluxos de rede com rotação de 60 s em `/var/cache/nfdump` para Top Talkers, Top Portas e alertas. |
| **Console Web** | CoreLab (Django `5.2.18` + Gunicorn `26.2.0`) | `8000/TCP` (HTTPS/TLS) | `192.168.100.10:8000` | Interface web centralizada com certificado TLS autoassinado, independente do Apache. |
| **Micro-Agente Local** | `console-agente.py` (Python stdlib) | `8765/TCP` (HTTP) | Exclusivamente `127.0.0.1:8765` | Controle privilegiado local independente de SSH e Apache, autenticado por Bearer token. |
| **Agente VDI Host** | `vdi_agente.ps1` (PowerShell 5.1) | `8780/TCP` (HTTP) | Exclusivamente `192.168.56.1:8780` | Orquestração do VirtualBox (`VBoxManage.exe`) e coleta de métricas reais do host físico Windows. |

---

## 4. Migração Controlada de IP Estático + `/etc/hosts` para DHCP + DNS (e Reversão)

### 4.1 Pré-condições no Debian 13.6
1. Confirmar BIND 9 ativo e respondendo na rede interna:
   ```bash
   sudo named-checkconf
   sudo systemctl is-active named
   dig @192.168.100.10 site.empresa.test A +short
   ```
2. Confirmar Kea DHCPv4 ativo em `enp0s8` com reserva cadastrada para o MAC do Ubuntu (`08:00:27:07:1a:ec` → `192.168.100.20`):
   ```bash
   sudo runuser -u _kea -- /usr/sbin/kea-dhcp4 -t /etc/kea/kea-dhcp4.conf
   sudo systemctl is-active kea-dhcp4-server
   ```

### 4.2 Passo a Passo da Migração no Cliente Ubuntu
Executar sempre com acesso ao console da VM Ubuntu:

```bash
# 1. Backup preventivo do /etc/hosts
sudo cp -a /etc/hosts /etc/hosts.bak

# 2. Remover apenas as entradas estáticas de teste de empresa.test (preservando localhost)
sudo sed -i '/empresa\.test/d' /etc/hosts

# 3. Registrar a configuração anterior do NetworkManager (ou netplan)
nmcli connection show
# Exemplo alterando a conexão da placa interna enp0s3 para DHCP (sem gateway):
sudo nmcli connection modify "<NOME_CONEXAO_LAB>" ipv4.method auto ipv4.addresses "" ipv4.gateway "" ipv4.dns ""
sudo nmcli connection down "<NOME_CONEXAO_LAB>" && sudo nmcli connection up "<NOME_CONEXAO_LAB>"

# 4. Validar obtenção via DHCP + resolução via DNS interno (sem /etc/hosts)
ip -br addr
resolvectl status
getent hosts site.empresa.test
getent hosts console.empresa.test
curl --fail --max-time 5 http://site.empresa.test/
```

**Evidência esperada:**
- `enp0s3` recebe `192.168.100.20/24` (da reserva no Kea) e aparece em `/var/lib/kea/kea-leases4.csv` e na aba **Concessões** do CoreLab.
- `resolvectl status` exibe `DNS Servers: 192.168.100.10` e domínio `empresa.test`.
- `getent hosts site.empresa.test` resolve `192.168.100.10` sem entradas em `/etc/hosts`.

### 4.3 Procedimento de Reversão (Volta para Configuração Estática da N1)
Caso seja necessário retornar imediatamente à configuração estática anterior no Ubuntu:

```bash
# 1. Restaurar /etc/hosts original
sudo cp -a /etc/hosts.bak /etc/hosts

# 2. Reaplicar IP estático 192.168.100.20/24 na interface interna
sudo nmcli connection modify "<NOME_CONEXAO_LAB>" ipv4.method manual ipv4.addresses 192.168.100.20/24 ipv4.gateway "" ipv4.dns ""
sudo nmcli connection down "<NOME_CONEXAO_LAB>" && sudo nmcli connection up "<NOME_CONEXAO_LAB>"

# 3. Conferir conectividade
ip -br addr
getent hosts site.empresa.test
```
