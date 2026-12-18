"""Comandi per creare e gestire il server VPN. Si usa tramite ./vpn.sh"""

import argparse
import base64
import getpass
import ipaddress
import json
import os
import re
import secrets
import string
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

import segno
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / ".venv" / "bin"
VARS = ROOT / "inventory" / "group_vars" / "all"
DEFAULTS, CONFIG, VAULT = VARS / "00-defaults.yml", VARS / "10-config.yml", VARS / "20-vault.yml"
VAULT_PASS = ROOT / ".vault_pass"


# --- Utilità -------------------------------------------------------------------


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], cwd=ROOT, **kwargs)


def playbook(name, *args):
    sys.exit(run(BIN / "ansible-playbook", name, *args).returncode)


def on_server(command):
    """Esegue un comando come root sul server già configurato."""
    return run(BIN / "ansible", "vpn", "--become", "-m", "ansible.builtin.shell", "-a", command).returncode


def load_config():
    if not CONFIG.exists() or not VAULT.exists():
        sys.exit("Configurazione mancante: lancia prima ./vpn.sh init")
    return yaml.safe_load(DEFAULTS.read_text()) | yaml.safe_load(CONFIG.read_text())


def load_vault():
    out = run(BIN / "ansible-vault", "view", VAULT, check=True, capture_output=True, text=True)
    return yaml.safe_load(out.stdout)


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    path.chmod(0o600)


def token(length=40):
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(length))


def ask(label, default=None, check=None, error="Valore non valido"):
    while True:
        value = input(f"{label}{f' [{default}]' if default else ''}: ").strip() or (default or "")
        if check is None or check(value):
            return value
        print(f"  {error}")


# --- init ----------------------------------------------------------------------


def is_public_ipv4(value):
    try:
        return ipaddress.IPv4Address(value).is_global
    except ValueError:
        return False


def choose_ssh_key():
    """Restituisce (chiave privata, testo della chiave pubblica)."""
    ssh_dir = Path.home() / ".ssh"
    keys = [p for p in sorted(ssh_dir.glob("*.pub")) if p.with_suffix("").exists()]
    print("\nChiave SSH da usare per entrare nel server:")
    for i, key in enumerate(keys, 1):
        print(f"  {i}) {key.name}")
    print(f"  {len(keys) + 1}) creane una nuova, dedicata a questo server")
    options = [str(i) for i in range(1, len(keys) + 2)]
    choice = int(ask("Scelta", options[-1], lambda v: v in options))
    if choice <= len(keys):
        private = keys[choice - 1].with_suffix("")
    else:
        private = ssh_dir / "id_vpn"
        if private.exists():
            sys.exit(f"{private} esiste già: rilancia e selezionala dall'elenco.")
        ssh_dir.mkdir(mode=0o700, exist_ok=True)
        print("Puoi proteggerla con una passphrase (consigliato) o lasciare vuoto.")
        run("ssh-keygen", "-t", "ed25519", "-C", "vpn", "-f", private, check=True)
        print(f"Se hai messo una passphrase: ssh-add {private}")
    public = Path(f"{private}.pub").read_text().strip()
    return str(private), public


def ask_domain():
    print("\nNome pubblico della VPN:")
    print("  1) DuckDNS (gratuito, il playbook lo tiene aggiornato)")
    print("  2) un dominio mio (i record DNS li creo io)")
    if ask("Scelta", "1", lambda v: v in ("1", "2")) == "1":
        print("Crea il sottodominio su https://www.duckdns.org e copia il token.")
        name = ask(
            "Sottodominio (la parte prima di .duckdns.org)",
            check=lambda v: re.fullmatch(r"[a-z0-9][a-z0-9-]*", v.removesuffix(".duckdns.org")),
            error="Solo lettere minuscole, numeri e trattini",
        )
        while True:
            duck_token = getpass.getpass("Token DuckDNS (non viene mostrato): ").strip()
            if re.fullmatch(r"[0-9a-fA-F-]{36}", duck_token):
                break
            print("  Il token ha la forma xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
        return "duckdns", f"{name.removesuffix('.duckdns.org')}.duckdns.org", duck_token
    domain = ask(
        "Dominio (es. vpn.example.com)",
        check=lambda v: re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}", v),
    )
    print(f"Crea questi record A verso il server: {domain} e *.{domain}")
    return "none", domain, ""


def ask_web_password():
    print("\nPassword per il login web (Authelia). Invio = la genero io.")
    while True:
        password = getpass.getpass("Password: ")
        if not password:
            return token(24)
        if len(password) < 12:
            print("  Almeno 12 caratteri")
        elif password != getpass.getpass("Ripeti la password: "):
            print("  Le password non coincidono")
        else:
            return password


def cmd_init(args):
    if CONFIG.exists() and not args.force:
        sys.exit(
            "Esiste già una configurazione. Per rifarla da zero: ./vpn.sh init --force\n"
            "(le password cambiano: usalo solo prima del primo deploy o per un server nuovo)"
        )
    print("Configurazione del server VPN\n")
    server_ip = ask("IP pubblico della VPS", check=is_public_ipv4, error="Serve un IPv4 pubblico")
    bootstrap_user = ask("Utente con cui la VPS ti fa entrare ora", "root")
    admin_user = ask(
        "Nome del nuovo utente amministratore",
        check=lambda v: re.fullmatch(r"[a-z][a-z0-9_-]{0,30}", v) and v not in ("root", "admin"),
        error="Minuscole, numeri, - e _ (root e admin non sono ammessi)",
    )
    private_key, public_key = choose_ssh_key()
    provider, domain, duck_token = ask_domain()
    web_password = ask_web_password()

    oidc_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    vault = {
        "vault_sudo_password": token(24),
        "vault_web_password": web_password,
        "vault_wg_easy_password": token(24),
        "vault_totp_secret": base64.b32encode(secrets.token_bytes(32)).decode().rstrip("="),
        "vault_duckdns_token": duck_token,
        "vault_hash_seed": token(),
        "vault_authelia_jwt_secret": token(64),
        "vault_authelia_session_secret": token(64),
        "vault_authelia_storage_key": token(64),
        "vault_oidc_hmac_secret": token(64),
        "vault_oidc_client_secret": token(64),
        "vault_oidc_private_key": oidc_key.decode(),
    }
    config = {
        "server_ip": server_ip,
        "bootstrap_user": bootstrap_user,
        "admin_user": admin_user,
        "ssh_private_key": private_key,
        "ssh_public_key": public_key,
        "ddns_provider": provider,
        "domain": domain,
    }

    if not VAULT_PASS.exists():
        write_private(VAULT_PASS, token() + "\n")
    # I segreti passano da stdin: su disco finiscono solo già cifrati.
    # unsafe: un valore che contenesse {{ }} non va interpretato come template.
    encrypted = run(
        BIN / "ansible-vault", "encrypt", "--output", "-",
        input=dump_vault(vault), check=True, capture_output=True, text=True,
    ).stdout
    write_private(VAULT, encrypted)
    write_private(CONFIG, "---\n" + yaml.safe_dump(config, sort_keys=False, width=1000))
    print(f"\nFatto. Configurazione in {CONFIG.relative_to(ROOT)}")
    print("Prossimo passo: ./vpn.sh deploy")


def dump_vault(vault):
    lines = [f"{key}: !unsafe {json.dumps(value)}" for key, value in vault.items()]
    return "---\n" + "\n".join(lines) + "\n"


yaml.SafeLoader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))


# --- deploy --------------------------------------------------------------------


def can_login(config, user, port):
    return run(
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=accept-new", "-i", config["ssh_private_key"],
        "-p", config[port], f"{config[user]}@{config['server_ip']}", "true",
        capture_output=True,
    ).returncode == 0


def cmd_deploy(args):
    config = load_config()
    if not can_login(config, "admin_user", "ssh_port") and not can_login(
        config, "bootstrap_user", "bootstrap_port"
    ):
        print("La chiave SSH non è ancora sul server: la copio. Serve la password data dal provider.")
        copied = run(
            "ssh-copy-id", "-i", f"{config['ssh_private_key']}.pub",
            "-o", "StrictHostKeyChecking=accept-new", "-p", config["bootstrap_port"],
            f"{config['bootstrap_user']}@{config['server_ip']}",
        )
        if copied.returncode != 0:
            sys.exit(
                "Copia della chiave non riuscita. Controlla IP e password, oppure incolla la chiave\n"
                f"nel pannello del provider:\n{config['ssh_public_key']}"
            )
    playbook("site.yml", *args.extra)


# --- Gestione ------------------------------------------------------------------


def cmd_secrets(_args):
    config, vault = load_config(), load_vault()
    domain, user = config["domain"], config["admin_user"]
    uri = (
        f"otpauth://totp/{quote(domain)}:{quote(user)}?secret={vault['vault_totp_secret']}"
        f"&issuer={quote(domain)}&algorithm=SHA1&digits=6&period=30"
    )
    print(f"""
Pannello WireGuard : https://wg.{domain}
Pannello AdGuard   : https://adguard.{domain}

Login web (Authelia)
  utente           : {user}
  password         : {vault['vault_web_password']}

Server
  accesso          : ./vpn.sh ssh
  password di sudo : {vault['vault_sudo_password']}

Emergenza, se il login unico di wg-easy non funziona
  indirizzo        : https://wg.{domain}/login?auto_launch=false
  utente           : {user}
  password         : {vault['vault_wg_easy_password']}

Codice 2FA: inquadra il QR con la tua app (o inserisci {vault['vault_totp_secret']})
""")
    segno.make(uri, error="l").terminal(compact=True)


def cmd_ssh(args):
    c = load_config()
    command = ["ssh", "-i", c["ssh_private_key"], "-o", "IdentitiesOnly=yes",
               "-p", str(c["ssh_port"]), f"{c['admin_user']}@{c['server_ip']}", *args.extra]
    os.execvp("ssh", command)


def cmd_status(_args):
    stack = load_config()["stack_dir"]
    sys.exit(on_server(
        f"cd {stack} && docker compose ps --format 'table {{% raw %}}{{{{.Service}}}}\\t{{{{.Status}}}}{{% endraw %}}'"
        " && echo && docker compose exec -T wg-easy wg show wg0"
        " && echo && fail2ban-client status sshd"
        " && echo && df -h / && free -h"
    ))


def cmd_code(_args):
    stack = load_config()["stack_dir"]
    sys.exit(on_server(f"cat {stack}/authelia/notification.txt"))


def cmd_update(_args):
    load_config()
    print("Scarico le nuove versioni e riavvio i container aggiornati...")
    sys.exit(on_server("systemctl start vpn-update.service && echo Aggiornamento completato"))


def cmd_backup(_args):
    load_config()
    (ROOT / "backups").mkdir(mode=0o700, exist_ok=True)
    playbook("playbooks/backup.yml")


def cmd_restore(args):
    load_config()
    path = Path(args.file).resolve()
    if not path.is_file():
        sys.exit(f"File non trovato: {path}")
    print("I dati attuali sul server (client VPN, impostazioni) verranno sostituiti dal backup.")
    if input("Scrivi 'ripristina' per continuare: ").strip() != "ripristina":
        sys.exit("Annullato.")
    playbook("playbooks/restore.yml", "-e", json.dumps({"backup_path": str(path)}))


def main():
    parser = argparse.ArgumentParser(prog="./vpn.sh", description="Crea e gestisce il tuo server VPN.")
    sub = parser.add_subparsers(required=True, metavar="comando")

    p = sub.add_parser("init", help="crea la configurazione rispondendo a poche domande")
    p.add_argument("--force", action="store_true", help="sovrascrive la configurazione esistente")
    p.set_defaults(func=cmd_init)

    for name, func, text in (
        ("deploy", cmd_deploy, "configura il server (si può rilanciare quando vuoi)"),
        ("ssh", cmd_ssh, "apre una sessione sul server"),
    ):
        sub.add_parser(name, help=text).set_defaults(func=func)

    for name, func, text in (
        ("secrets", cmd_secrets, "mostra indirizzi, password e QR del 2FA"),
        ("status", cmd_status, "stato di container, client VPN e server"),
        ("code", cmd_code, "mostra l'ultimo codice di conferma di Authelia"),
        ("update", cmd_update, "aggiorna subito i container"),
        ("backup", cmd_backup, "scarica un backup in backups/"),
    ):
        sub.add_parser(name, help=text).set_defaults(func=func)

    p = sub.add_parser("restore", help="ripristina un backup")
    p.add_argument("file")
    p.set_defaults(func=cmd_restore)

    args, extra = parser.parse_known_args()
    if extra and args.func not in (cmd_deploy, cmd_ssh):
        parser.error(f"argomenti non riconosciuti: {' '.join(extra)}")
    args.extra = extra
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nInterrotto.")
