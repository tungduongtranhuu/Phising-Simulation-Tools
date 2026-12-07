# PhishGuard

**Analyse statique d'e-mails de phishing — un outil CLI défensif (blue team).**

PhishGuard répond à la question qu'un analyste SOC se pose chaque jour : **ce `.eml`
est-il un e-mail de phishing ?** Il analyse le message de façon statique, contrôle
les résultats SPF/DKIM/DMARC consignés dans ses en-têtes, la cohérence
From/Reply-To/Return-Path, la chaîne `Received`, les domaines expéditeurs sosies ou
récents, les URL, les pièces jointes et le contenu, extrait et enrichit les IOC,
puis attribue un score au message et le relie à MITRE ATT&CK.

> **Défensif et statique par conception.** PhishGuard n'envoie jamais d'e-mail,
> n'ouvre jamais de lien et n'exécute jamais de pièce jointe. Ce n'est pas un outil
> de campagne de phishing. Voir [Sécurité et éthique](#sécurité-et-éthique).

## Architecture

```
            suspect.eml
                  │
           ┌──────▼──────┐
           │ CLI (typer) │
           └──────┬──────┘
                  ▼
           Analyse de l'e-mail
      parser ▸ headers ▸ sender
      urls ▸ attachments ▸ content
                  │
      Enrichissement threat intel
   (VirusTotal / AbuseIPDB / URLhaus)
                  ▼
      Score ▸ verdict ▸ MITRE ATT&CK
   ┌─────────┬──────────┬───────────┬──────────────┐
   Terminal  JSON       HTML        alerts.json ─▶ Wazuh
```

## Installation

```bash
python -m pip install -r requirements.txt       # fonctionnalités de base
# bibliothèques optionnelles d'inspection approfondie (vérif. DKIM, WHOIS, type de fichier, macros) :
python -m pip install -e ".[full]"
cp .env.example .env                             # ajouter des clés d'API gratuites (optionnel)
```

Les fonctionnalités de base marchent sans clé d'API et avec `--offline`. Les
bibliothèques optionnelles (`dkimpy`, `python-whois`, `python-magic`, `oletools`)
activent des contrôles supplémentaires ; en leur absence, ces contrôles sont
ignorés, pas mis en échec.

## Utilisation

```bash
python -m phishguard email samples/phishing/paypal_lookalike.eml
python -m phishguard email samples/phishing/paypal_lookalike.eml --html report.html --siem
python -m phishguard email samples/ --summary   # traiter un dossier en lot
python -m phishguard email sample.eml --offline # aucun appel WHOIS / TI
```

(Après `pip install -e .`, la commande plus courte `phishguard ...` fonctionne aussi.)

## Contrôles

Résultats d'authentification · re-vérification DKIM · From/Reply-To/Return-Path ·
usurpation du nom affiché · chaîne `Received` / IP d'origine · Message-ID ·
âge du domaine · typosquatting · punycode · texte du lien vs href ·
URL à IP brute / raccourcies · TLD à risque · mots-clés d'identifiants ·
formulaires HTML · hash des pièces jointes · type réel du fichier · extensions
dangereuses et doubles · macros Office · archives protégées par mot de passe ·
mots-clés d'urgence / financiers / de politesse générique.

## Score

Les constats s'additionnent. `0–29 sain`, `30–59 suspect`, `≥60 phishing`.

Les pondérations, mots-clés, marques et TLD à risque se trouvent dans
`config/*.yaml` — ajustables sans toucher au code.

## MITRE ATT&CK

`T1566.001` Spearphishing Attachment · `T1566.002` Spearphishing Link ·
`T1583.001` Acquire Infrastructure: Domains.

## SIEM (Wazuh)

`--siem` ajoute une ligne JSON compacte par résultat dans `alerts.json`
(`/var/log/phishguard/alerts.json` sous Linux ; `logs/alerts.json` en dev sous Windows).
Branchez-le avec les fichiers de [`wazuh/`](wazuh/) : ajoutez `ossec_localfile.xml` au
`ossec.conf` de l'agent et `local_rules.xml` au manager, puis validez avec
`wazuh-logtest`.

## Évaluation (suivi des faux positifs)

Testez toujours aussi sur des e-mails **légitimes**, afin de pouvoir annoncer un taux
de faux positifs (une question que les recruteurs adorent).

| Jeu de données | E-mails | Corrects | Faux positifs | Faux négatifs |
|----------------|---------|----------|---------------|---------------|
| Phishing       | …       | …        | –             | …             |
| Légitimes      | …       | –        | …             | –             |

À compléter après avoir lancé l'outil sur votre corpus d'échantillons.

## Tests

```bash
python -m pytest -q
```

## Sécurité et éthique

- Analyse statique uniquement ; travaillez dans une VM lorsque vous manipulez des échantillons réels.
- N'ouvrez jamais les liens ni les pièces jointes des e-mails analysés.
- N'envoyez que des **hash** à VirusTotal — n'y téléversez jamais de fichiers.
- Tous les IOC des rapports sont **neutralisés** (`hxxp`, `[.]`).
- Ne commitez jamais de clés d'API (`.env` est ignoré par git) ni de vrais e-mails personnels.

## Feuille de route

Ingestion IMAP d'une boîte de signalement · détection de QR codes (quishing) ·
petite interface FastAPI · export STIX/MISP · règles Sigma.

## Licence

MIT
