# OSINT Recon

Outil de reconnaissance OSINT en ligne de commande. Tu donnes un nom de domaine, il cartographie la surface d'attaque et génère un **rapport HTML** propre, auto-contenu, style terminal.

Zéro dépendance obligatoire — Python 3.8+ et la bibliothèque standard suffisent.

## Ce qu'il collecte

| Module | Source | Type |
|---|---|---|
| **Sous-domaines** | Certificate Transparency (crt.sh) + bruteforce wordlist | passif / actif |
| **DNS** | DNS-over-HTTPS (A, AAAA, MX, NS, TXT, SOA, CAA) | passif |
| **Ports ouverts** | scan TCP connect sur ports communs | **actif** |
| **Technologies** | en-têtes HTTP, cookies, signatures HTML (WordPress, Next.js, Cloudflare…) | passif |
| **Certificat TLS** | handshake 443 : sujet, émetteur, validité, SAN | passif |

Le rapport sort en `recon_<domaine>.html`.

## Installation

```bash
git clone https://github.com/kiliankrp-max/osint-recon.git
cd osint-recon
```

Rien à installer. `cryptography` est optionnel (le parsing du certificat marche déjà en stdlib).

## Usage

```bash
python osint_recon.py exemple.com
```

Confirmation d'autorisation demandée au lancement. Pour la sauter :

```bash
python osint_recon.py exemple.com -y -o rapport.html
```

Recon passive uniquement (aucune connexion active vers la cible) :

```bash
python osint_recon.py exemple.com -y --no-ports
```

### Options

| Flag | Effet |
|---|---|
| `-o, --output` | fichier HTML de sortie |
| `-p, --ports` | ports à scanner, ex `80,443,8080` |
| `-t, --timeout` | timeout réseau en secondes (défaut 4) |
| `-w, --workers` | threads concurrents (défaut 100) |
| `--no-bruteforce` | pas de bruteforce de sous-domaines (crt.sh seul) |
| `--no-ports` | pas de scan de ports (tout passif) |
| `-y, --yes` | confirme l'autorisation sans prompt |

## À quoi ça sert

- **Pentest / bug bounty** — phase de reconnaissance, cartographier la surface avant l'engagement.
- **Défense / audit** — voir ce qu'un attaquant voit de ton infra, repérer ce qui traîne exposé.
- **Due diligence** — évaluer la posture sécurité d'une organisation.

## Légal

Usage autorisé **uniquement** sur les domaines que tu possèdes ou pour lesquels tu as une autorisation écrite. La reconnaissance passive (DNS, certificats, sous-domaines) lit des registres publics. Le **scan de ports est actif** : ne le lance que sur tes propres cibles ou avec autorisation. La reconnaissance non autorisée peut être illégale.
