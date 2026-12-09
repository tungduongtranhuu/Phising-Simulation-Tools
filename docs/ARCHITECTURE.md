# Architecture de PhishGuard

PhishGuard analyse **statiquement** un fichier `.eml` et répond à une question : cet
e-mail est-il du phishing ? Il ne suit aucun lien, n'exécute aucune pièce jointe et
n'envoie jamais d'e-mail. Seuls des hash, l'IP expéditrice et les URL peuvent être
envoyés à des services de threat intelligence (désactivable avec `--offline`).

## 1. Vue d'ensemble

```
                suspect.eml  (ou un dossier de .eml)
                      │
                CLI (Typer) ── cli.py
                      ▼
             analyse_file()  ── email_analysis/__init__.py
   parser ▸ headers ▸ sender ▸ urls ▸ attachments ▸ content
                      │   chaque module renvoie une liste de Finding
                      ▼
            IOC (URL, IP, domaines, SHA256)
                      ▼
   Threat intelligence (optionnel) ── intel/
   VirusTotal · AbuseIPDB · URLhaus  + cache SQLite 24 h
                      ▼
       Scorer ── score ▸ verdict ▸ MITRE ATT&CK
                      ▼
   ┌──────────────────┼────────────────────┐
 --console          --json                 -o
 terminal (Rich)  logs/alerts.json      fichier JSON
                  (1 ligne / e-mail)
              IOC neutralisés partout (hxxp, [.])
```

Trois principes guident le code :

- **Les modules d'analyse détectent, le scorer note.** Un module ne crée que des
  `Finding` (id, titre, sévérité, détail, recommandation). Les points sont attribués
  ensuite par le scorer.
- **Les chiffres vivent dans la configuration.** Poids, seuils, marques, listes de
  domaines et d'extensions sont dans `config/*.yaml`. On ajuste la détection sans
  toucher au Python.
- **Dégradation gracieuse.** Une bibliothèque absente (`python-magic`, `bs4`), une clé
  d'API manquante ou une API en panne désactive seulement le contrôle concerné, jamais
  l'analyse entière.

## 2. Organisation du code

| Chemin | Rôle |
|---|---|
| `phishguard/cli.py` | Commande `email` : options, boucle sur les fichiers, choix des sorties |
| `phishguard/email_analysis/parser.py` | Lecture sûre du `.eml` (MIME, encodages) en mémoire : en-têtes, texte, HTML, pièces jointes |
| `phishguard/email_analysis/headers.py` | Authentification, cohérence des adresses, IP d'origine (B1–B3, B5, B6) |
| `phishguard/email_analysis/sender.py` | Nom affiché et domaine expéditeur (B4, B9, B10) |
| `phishguard/email_analysis/urls.py` | Extraction et analyse des liens, jamais visités (B9–B13) |
| `phishguard/email_analysis/attachments.py` | Hash et type des pièces jointes, jamais ouvertes (B19–B21) |
| `phishguard/email_analysis/content.py` | Mots-clés d'ingénierie sociale (B24–B26) |
| `phishguard/email_analysis/scorer.py` | Points, score, verdict, techniques MITRE |
| `phishguard/intel/` | `virustotal.py`, `abuseipdb.py`, `urlhaus.py`, `cache.py` |
| `phishguard/output/` | `console.py` (Rich), `json_out.py` (JSON neutralisé), `labels.py` (libellés FR) |
| `phishguard/models.py` | `Severity`, `Finding`, `IOCs`, `EmailReport` |
| `phishguard/utils.py` | `registered_domain`, `defang`, `defang_text`, `levenshtein` |
| `config/` | `scoring.yaml`, `brands.yaml`, `risky_tlds.yaml`, `keywords.yaml` |

## 3. Modèle de données

- **`Finding`** : une détection. `points` vaut 0 à la création et est rempli par le scorer.
- **`IOCs`** : `urls`, `ips` (IP expéditrice), `domains`, `hashes` (SHA256).
- **`EmailReport`** : le résultat d'un e-mail (`subject`, `sender`, `sender_ip`, `auth`,
  `score`, `verdict`, `findings`, `iocs`, `mitre`) plus `intel`, le journal des appels
  de threat intelligence. Les valeurs sont stockées **brutes**. Elles sont neutralisées
  uniquement à la sortie, pour que les comparaisons internes et les requêtes d'API
  utilisent les vraies valeurs.

## 4. Les règles de détection

| ID | Module | Ce qui est détecté | Sévérité | Points | MITRE |
|---|---|---|---|---|---|
| B1 | headers | Résultat SPF / DKIM / DMARC défavorable (`fail`, `softfail`, `none`…) | info → élevée | DMARC 25, SPF 15, DKIM 10, × facteur de sévérité | T1684.002 |
| B2 | headers | Aucune authentification : SPF, DKIM et DMARC tous absents ou `none` | élevée | 25 | T1684.002 |
| B3 | headers | Domaine Reply-To (moyenne) ou Return-Path (faible) différent du From | moyenne / faible | 15 | T1684.002 |
| B4 | sender | Nom affiché trompeur : adresse e-mail ou nom de marque dans le nom, domaine non officiel | élevée | 20 | T1684.001 |
| B5 | headers | IP publique d'origine (chaîne `Received`, de bas en haut) | — | IOC seulement | — |
| B6 | headers | En-tête From malformé ou à plusieurs adresses | moyenne | 5 | — |
| B9 | sender, urls | Domaine sosie d'une marque : homoglyphes (`paypa1`), combosquatting (`paypal-secure`), faute de frappe, marque en sous-domaine (liens) | élevée | 30 | T1583.001 |
| B10 | sender, urls | Domaine punycode (`xn--`) | élevée | 30 | T1583.001 |
| B11 | urls | Lien hébergé sur une plateforme gratuite souvent abusée (`run.app`, `pages.dev`, `github.io`…) | moyenne | 10 | T1583.006, T1566.002 |
| B12 | urls | Destination masquée : texte du lien ≠ domaine du href, ou astuce `@` (`paypal.com@evil.xyz`) | élevée | 20 | T1566.002 |
| B13 | urls | Raccourcisseur d'URL (`bit.ly`, `t.co`…) | moyenne | 10 | T1566.002 |
| B19 | attachments | Type réel exécutable (python-magic) derrière une extension anodine | élevée | 30 | T1036.008, T1566.001 |
| B20 | attachments | Extension dangereuse (`exe`, `js`, `hta`, `iso`, `lnk`, `html`…, 22 au total) | élevée | 30 | T1566.001, T1204.002 |
| B21 | attachments | Double extension (`facture.pdf.exe`) | élevée | 30 | T1036.007, T1566.001 |
| B24 | content | Langage de pression / d'urgence | faible | 5 | — |
| B25 | content | Appât financier | faible | 5 | — |
| B26 | content | Formule de politesse générique | info | 5 | — |
| VT | intel | Hash de pièce jointe signalé par ≥ 3 moteurs VirusTotal | critique | 40 | — |
| ABUSEIPDB | intel | IP expéditrice avec un score AbuseIPDB > 50 | élevée | 15 | — |
| URLHAUS | intel | URL répertoriée par URLhaus (distribution de malware) | critique | 40 | — |

Précisions utiles :

- **B1** : seul le facteur de sévérité de B1 multiplie les points (`high` 1.0, `medium`
  0.5, `low` 0.25, `info` 0). Si ARC (`i=1`) indique `pass`, un échec moyen ou élevé est
  rétrogradé en faible (e-mail transféré). PhishGuard lit les résultats inscrits dans
  `Authentication-Results` et ne revérifie pas le DNS.
- **B9 faute de frappe** : distance de Levenshtein ≤ `max_distance` (`brands.yaml`).
  Pour les marques de moins de 7 lettres, seule une lettre remplacée est acceptée
  (`paypai`), pas une lettre ajoutée ou retirée, afin d'éviter des faux positifs comme
  `cloud` ↔ `icloud`. Un domaine officiel de n'importe quelle marque n'est jamais un sosie.
- **B12** : le texte d'un lien qui ressemble à un nom de fichier (`Rapport.zip`, liste
  `file_like_tlds`) n'est pas pris pour un domaine.
- **B20 / B21** utilisent la même liste `dangerous_extensions` : ajouter une extension
  dans le YAML met à jour les deux règles.
- **Une alerte par règle et par e-mail** pour les règles d'URL (sauf B12 texte ≠ href),
  afin qu'une newsletter avec 50 liens ne fasse pas exploser le score.

## 5. Score et verdict

```
score = somme des points des constats     (mots-clés B24–B26 plafonnés à 15 au total)
score < 30        → sain
30 ≤ score < 60   → suspect
score ≥ 60        → phishing
```

Les techniques MITRE ATT&CK du rapport sont celles des constats qui rapportent au moins
un point (un SPF `none` à 0 point n'ajoute aucune technique).

## 6. Threat intelligence

`build_enricher()` est appelé une fois par exécution. Il renvoie `None` avec `--offline`,
sans le module `requests` ou sans aucune clé dans `.env` (`VT_API_KEY`,
`ABUSEIPDB_API_KEY`, `URLHAUS_KEY`). Chaque service ne tourne que si sa clé existe.

| Service | Ce qui est envoyé | Constat |
|---|---|---|
| VirusTotal | SHA256 des pièces jointes (jamais le fichier) | `VT` |
| AbuseIPDB | IP expéditrice | `ABUSEIPDB` |
| URLhaus | 10 premières URL de l'e-mail | `URLHAUS` |

- **Cache SQLite** (`.cache/intel.sqlite`, 24 h) : les réponses valides, y compris
  « rien trouvé », sont réutilisées pour préserver les quotas gratuits. Les erreurs
  (401, 429, réseau) ne sont pas mises en cache.
- **Journal des appels** (`report.intel`) : chaque appel est noté avec son code HTTP ou
  `cache`, son résultat et le quota restant, ou la raison de l'absence d'appel (pas de
  clé, rien à vérifier). La console l'affiche même quand rien n'est détecté.
- Délai de 10 s par requête, toute exception est absorbée : une API lente ou en panne ne
  bloque jamais l'analyse.

## 7. Sorties

| Option | Sortie | Contenu |
|---|---|---|
| `--console` (défaut) | Terminal | Panneau de synthèse, tableau des constats, tableau des IOC, section Threat intelligence |
| `--json` | `logs/alerts.json` | Une ligne JSON par e-mail (NDJSON), ajoutée en fin de fichier : rapport complet + champ `intel` |
| `-o fichier.json` | Fichier choisi | Rapport JSON (objet pour un e-mail, liste pour un dossier) |

Toutes les sorties neutralisent les IOC, y compris ceux cachés dans le texte (objet,
expéditeur, titres et détails des constats) grâce à `defang_text` :
`http://evil.xyz` → `hxxp[://]evil[.]xyz`.

## 8. Configuration

| Fichier | Contenu |
|---|---|
| `config/scoring.yaml` | Seuils de verdict, facteurs de sévérité de B1, poids de chaque constat, plafond des mots-clés |
| `config/brands.yaml` | Marques imitées : noms, domaines officiels, boîtes mail grand public, `any_tld`, `generic`, `max_distance` |
| `config/risky_tlds.yaml` | `shorteners` (B13), `abusable_hosting` (B11), `file_like_tlds` (B12), `dangerous_extensions` (B20/B21) |
| `config/keywords.yaml` | Mots-clés FR + EN : `pressure` (B24), `financial` (B25), `generic_greeting` (B26) |

Les fichiers sont lus une seule fois par exécution (`lru_cache`).

## 9. Limites connues

- Pas de revérification DNS de SPF/DKIM/DMARC ; l'en-tête ARC `i=1` est cru sans
  vérifier `ARC-Seal`.
- B9 ne connaît que les marques de `brands.yaml`.
- `content.py` compare des sous-chaînes sur le HTML brut.
- Les URL contenues dans les pièces jointes (PDF, HTML) ou dans des QR codes ne sont pas
  analysées.
- La commande renvoie toujours le code de sortie 0, quel que soit le verdict.
