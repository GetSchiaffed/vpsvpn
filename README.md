# VPN personale

Trasforma una VPS appena comprata in un server VPN WireGuard con blocco della
pubblicità e pannelli web protetti da 2FA. Si lancia dal proprio computer:
Ansible si collega alla VPS via SSH e fa il resto.

## Cosa serve

- Una **VPS** KVM con IPv4 pubblico, almeno 1 GB di RAM, e Debian 12/13 o Ubuntu 22.04/24.04/26.04
- Un sottodominio gratuito su [duckdns.org](https://www.duckdns.org) (o un dominio proprio)
- Python 3.11+ sul computer (`brew install python`)
- Un'app per i codici 2FA sul telefono

Se il provider ha un firewall nel suo pannello, apri: 22/tcp, 80/tcp, 443/tcp, 51820/udp.

## Uso

```bash
./vpn.sh init      # poche domande: IP, utente, chiave SSH, DuckDNS, password
./vpn.sh deploy    # configura il server
./vpn.sh secrets   # indirizzi, password e QR per il 2FA
```

Poi apri `https://wg.TUODOMINIO`, fai login, crea un client per ogni dispositivo
e inquadra il QR con l'app WireGuard.

| Comando | Cosa fa |
|---|---|
| `./vpn.sh deploy` | Applica la configurazione. Si può rilanciare quando vuoi |
| `./vpn.sh status` | Stato di container, client e server |
| `./vpn.sh ssh` | Entra nel server |
| `./vpn.sh code` | Codice di conferma di Authelia (quando aggiungi un dispositivo 2FA) |
| `./vpn.sh update` | Aggiorna subito i container |
| `./vpn.sh backup` | Scarica client e impostazioni in `backups/` |
| `./vpn.sh restore FILE` | Ripristina un backup |

## Cosa viene configurato

**Server**: aggiornamenti di sicurezza automatici con riavvio notturno se serve,
utente dedicato con sudo, SSH solo con chiave e senza root, firewall chiuso tranne
le porte elencate sopra, fail2ban, impostazioni di sicurezza del kernel.

**Servizi** (container in `/opt/vpn`):

| Servizio | Ruolo |
|---|---|
| wg-easy | WireGuard e pannello per gestire i client |
| AdGuard Home | DNS della VPN, blocca pubblicità e tracker |
| Authelia | Login unico con 2FA davanti ai pannelli |
| Caddy | HTTPS con certificati automatici |

I container si aggiornano ogni domenica mattina entro la stessa versione
principale. AdGuard fa eccezione: segue sempre l'ultima stabile.

## Personalizzare

I valori predefiniti sono in `inventory/group_vars/all/00-defaults.yml`. Per
cambiarne uno, riscrivilo in `10-config.yml` e rilancia `./vpn.sh deploy`.

Alcune cose valgono solo alla prima installazione, perché poi si gestiscono dai
pannelli: porta, reti e DNS di WireGuard, liste di AdGuard, password web.

## Cambiare VPS

1. `./vpn.sh backup`
2. In `10-config.yml` aggiorna `server_ip` (e `bootstrap_user`, se diverso)
3. `./vpn.sh deploy`, poi `./vpn.sh restore backups/FILE`

I dispositivi continuano a funzionare senza riconfigurarli, perché usano il nome
e non l'IP. Non rifare `init`: il backup si apre solo con i segreti attuali.

## Da conservare

`.vault_pass` e `20-vault.yml` insieme contengono tutte le password. Salvane una
copia in un posto sicuro (es. un password manager). Git li ignora entrambi. I file
in `backups/` contengono le chiavi dei client e non sono cifrati.

## Se qualcosa non va

- **Il nuovo accesso SSH non funziona durante il deploy**: il playbook ripristina da
  solo la configurazione precedente.
- **Chiuso fuori da SSH**: entra dalla console web del provider con l'utente admin e
  la password di sudo mostrata da `./vpn.sh secrets`.
- **Il certificato non arriva**: controlla che le porte 80 e 443 siano aperte anche
  nel pannello del provider. Dettagli: `sudo docker logs vpn-caddy-1`.
- **Troppi tentativi di login**: Authelia blocca l'IP per un'ora.
- **Un sito non funziona con la VPN**: sbloccalo dal registro di AdGuard.
