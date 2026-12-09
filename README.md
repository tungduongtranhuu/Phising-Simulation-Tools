# PhishGuard

<p align="center">
  <img src="assets/logo.png" alt="PhishGuard logo" width="180">
</p>

**Analyse statique d'e-mails de phishing — un outil CLI défensif (blue team).**

PhishGuard répond à la question qu'un analyste SOC se pose chaque jour : **ce `.eml`
est-il un e-mail de phishing ?** Il analyse le message de façon statique, contrôle
les résultats SPF/DKIM/DMARC consignés dans ses en-têtes, la cohérence
From/Reply-To/Return-Path, la chaîne `Received`, les domaines expéditeurs sosies,
les URL, les pièces jointes et le contenu, extrait et enrichit les IOC,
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
            ┌─────┴─────┐
       Terminal   logs/alerts.json
```

## Installation

```bash
python -m pip install -r requirements.txt       # toutes les dépendances
cp .env.example .env                             # ajouter des clés d'API gratuites (optionnel)
```

Toutes les règles marchent sans clé d'API et avec `--offline`. Sous Linux,
`python-magic` (type réel des pièces jointes) a besoin de la bibliothèque système
`libmagic` (`sudo apt install libmagic1`, souvent déjà présente) ; sous macOS :
`brew install libmagic`. Sous Windows, rien à installer en plus.

## Utilisation

Forme générale :

```bash
python -m phishguard email <CIBLE> [OPTIONS]
```

`<CIBLE>` (obligatoire) : un fichier `.eml`, ou un dossier — tous les `.eml` qu'il
contient, sous-dossiers compris, sont analysés l'un après l'autre. Mettez le chemin
entre guillemets s'il contient des espaces.

| Option | Valeur | Par défaut | Effet |
|---|---|---|---|
| `--console` | — | activé si ni `--console` ni `--json` | Affiche le rapport en couleurs dans le terminal (tableaux des constats, IOC, threat intelligence). |
| `--json` | — | désactivé | Ajoute le rapport **complet** en JSON dans `logs/alerts.json` (une ligne par e-mail, à la suite des précédentes). Sans `--console`, rien d'autre n'est affiché que le chemin du fichier. |
| `-o`, `--output` | un fichier | — | Écrit aussi le rapport JSON dans ce fichier (un objet pour un e-mail, une liste pour un dossier). |
| `--offline` | — | désactivé | Aucun appel threat intelligence (VirusTotal, AbuseIPDB, URLhaus, voir [Threat intelligence](#threat-intelligence)) ; toutes les autres règles tournent. |
| `--version` | — | — | Affiche la version et quitte (à placer avant `email`). |
| `--help` | — | — | Affiche l'aide (`python -m phishguard email --help` pour les options ci-dessus). |

Exemples :

| Besoin | Commande |
|---|---|
| Analyser un e-mail | `python -m phishguard email suspect.eml` |
| Analyser sans Internet / sans clé d'API | `python -m phishguard email suspect.eml --offline` |
| Analyser tout un dossier | `python -m phishguard email emails/` |
| Enregistrer le résultat dans `logs/alerts.json` | `python -m phishguard email suspect.eml --json` |
| Afficher **et** enregistrer dans `logs/alerts.json` | `python -m phishguard email suspect.eml --console --json` |
| Enregistrer le JSON dans un fichier | `python -m phishguard email suspect.eml -o rapport.json` |
| Tout combiner | `python -m phishguard email emails/ --offline --console --json -o rapport.json` |
| Voir la version | `python -m phishguard --version` |

Les options se combinent librement et peuvent être placées avant ou après `<CIBLE>`.
Après `pip install -e .`, la commande plus courte `phishguard email ...` fonctionne aussi.

## Threat intelligence

Sans `--offline`, PhishGuard interroge trois services gratuits pour les IOC de l'e-mail.
Chaque service ne tourne que si sa clé est renseignée dans `.env` (liens pour obtenir
les clés dans `.env.example`) :

| Service | Clé dans `.env` | Ce qui est envoyé | Constat si… | Points |
|---|---|---|---|---|
| VirusTotal | `VT_API_KEY` | le **hash** SHA-256 de chaque pièce jointe (jamais le fichier) | ≥ 3 moteurs le signalent → `VT` | 40 |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | l'IP expéditrice | score de confiance > 50 → `ABUSEIPDB` | 15 |
| URLhaus | `URLHAUS_KEY` | les URL (10 max par e-mail) | URL répertoriée comme malware → `URLHAUS` | 40 |

Les points se règlent dans `config/scoring.yaml` (`vt_detected`, `abuseipdb_high`,
`urlhaus_listed`).

**Ce qui s'affiche.** Avec `--console` (ou sans option de sortie), une section *Threat intelligence* est ajoutée
à la fin de chaque rapport, **même quand rien n'est détecté**, pour montrer ce qui a
été vérifié :

```
=== VirusTotal (hash) ===
aucune pièce jointe -> pas d'appel

=== AbuseIPDB (IP) ===
45[.]32[.]75[.]31  HTTP 200 OK (clé acceptée)  score=0 pays=US isp=Vultr Holdings, LLC
   quota restant : 996/1000

=== URLhaus (URL) ===
hxxps[://]exemple[.]run[.]app/...  cache (< 24 h, pas d'appel)  non listée
```

| Message | Signification |
|---|---|
| `HTTP 200 OK (clé acceptée)` | L'API a été appelée ; le résultat suit. |
| `HTTP 404 … inconnu de la base` | VirusTotal ne connaît pas ce hash (résultat normal, pas une erreur). |
| `HTTP 401 CLÉ REFUSÉE` | Clé absente, fausse ou expirée : vérifier `.env`. |
| `HTTP 429 QUOTA DÉPASSÉ` | Limite gratuite atteinte (VirusTotal : 4 requêtes/min, 500/jour). |
| `cache (< 24 h, pas d'appel)` | Résultat d'un **vrai appel API** fait il y a moins de 24 h, réutilisé sans nouvel appel. |
| `pas de clé … -> pas d'appel` | La clé de ce service est vide dans `.env`. |
| `aucune pièce jointe / IP / URL -> pas d'appel` | Rien à vérifier pour ce service dans cet e-mail. |
| `erreur réseau` | Pas de connexion, proxy, DNS… L'analyse continue sans ce service. |

Si aucune clé n'est renseignée, une seule ligne l'indique en haut du rapport. Avec
`--offline`, la section n'apparaît pas. En cas d'erreur, l'analyse ne s'arrête jamais :
le service est simplement ignoré. Avec `--json`, ce même journal d'appels est enregistré
dans le champ `intel` de chaque ligne de `logs/alerts.json` ; le fichier de `-o` ne
contient que les constats (`VT`, `ABUSEIPDB`, `URLHAUS`).

**Format de `logs/alerts.json`.** Une ligne JSON par e-mail analysé (format NDJSON) ;
chaque exécution ajoute ses lignes à la fin du fichier. Chaque ligne contient tout le
rapport : fichier, objet, expéditeur, IP, SPF/DKIM/DMARC, score, verdict, constats
(titre, détail, recommandation, points), IOC, techniques MITRE et le champ `intel`.
Tous les IOC y sont neutralisés (`hxxp`, `[.]`). Pour repartir d'un fichier vide :
`rm logs/alerts.json`.

**Cache.** Chaque réponse valide (y compris « rien trouvé ») est gardée 24 h dans
`.cache/intel.sqlite`, pour ne pas épuiser les quotas gratuits : relancer l'analyse du
même e-mail affiche donc `cache` au lieu de `HTTP 200`. Les erreurs (401, 429, réseau)
ne sont jamais mises en cache. Pour forcer de nouveaux appels, supprimez le cache :

```bash
rm .cache/intel.sqlite          # Windows : del .cache\intel.sqlite
```

## Contrôles

Résultats d'authentification · From/Reply-To/Return-Path ·
usurpation du nom affiché · chaîne `Received` / IP d'origine · Message-ID ·
typosquatting · punycode · texte du lien vs href ·
URL raccourcies · hash des pièces jointes · type réel du fichier · extensions
dangereuses et doubles ·
mots-clés d'urgence / financiers / de politesse générique.

## Score

Les constats s'additionnent. `0–29 sain`, `30–59 suspect`, `≥60 phishing`.

Les pondérations, mots-clés, marques et listes d'URL suspectes se trouvent dans
`config/*.yaml` — ajustables sans toucher au code.

## MITRE ATT&CK

`T1566.001` Spearphishing Attachment · `T1566.002` Spearphishing Link ·
`T1583.001` Acquire Infrastructure: Domains.

## Échantillons de test

Les e-mails de test sont rangés dans `samples test/` (dossier ignoré par git, non publié) :

| Dossier | Contenu | Source |
|---|---|---|
| `phishing/` | 20 e-mails de phishing **réels** (`sample-<n>.eml`) | corpus public [phishing_pot](https://github.com/rf-peixoto/phishing_pot) de rf-peixoto |
| `real/` | e-mails légitimes reçus dans ma propre boîte de réception | boîte mail personnelle (jamais publiés) |


Les échantillons de phishing proviennent du dépôt **phishing_pot**
(<https://github.com/rf-peixoto/phishing_pot>), une collection d'e-mails de phishing
réels destinée aux chercheurs et aux développeurs de règles de détection. Ce corpus est
distribué sous licence **CC BY-NC 4.0** (attribution, usage non commercial) : les
fichiers sont utilisés ici uniquement pour tester PhishGuard et gardent leur nom
d'origine (`sample-<n>.eml`), ce qui permet de retrouver chacun d'eux dans le dépôt
source. Ces e-mails contiennent de vrais liens malveillants : analyse statique
uniquement, n'ouvrez jamais leurs liens ni leurs pièces jointes.

## Évaluation (suivi des faux positifs)

Testez toujours aussi sur des e-mails **légitimes**, afin de pouvoir annoncer un taux
de faux positifs (une question que les recruteurs adorent).

| Jeu de données | E-mails | Corrects | Faux positifs | Faux négatifs |
|----------------|---------|----------|---------------|---------------|
| Phishing       | 20      | 13       | –             | 7             |
| Légitimes      | 11      | 11       | 0             | –             |

**Analyse** (mode `--offline`, seuils 30 / 60, un e-mail « suspect » ou « phishing » compte comme détecté) :

- **Taux de détection : 65 %** (13/20). 5 e-mails classés phishing, 8 suspects.
- **Faux négatifs : 35 %** (7/20). Trois obtiennent 0 point (aucune règle ne voit
  d'indice), les quatre autres restent sous le seuil de 30 (de 6 à 21 points), avec
  seulement des indices faibles (authentification, Reply-To, mots-clés).
- **Faux positifs : 0 %** (0/11), soit une spécificité de 100 %. Le seul faux positif
  initial (9,1 %) venait de B9 « faute de frappe » : un lien vers un domaine légitime à
  une seule lettre d'écart d'`icloud` était pris pour un sosie d'`icloud.com`. Pour les marques
  de moins de 7 lettres, B9 n'accepte plus qu'**une lettre remplacée** (`paypai`,
  `amazom`), et plus une lettre ajoutée ou retirée. Aucune détection de phishing perdue.
- **Exactitude globale : 77,4 %** (24/31).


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

