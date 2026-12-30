# Crypto_Project — ECDSA / Ed25519 et blockchain pédagogique à transactions signées

Projet universitaire en Python (ARMO — M1 SSI) : signatures numériques **ECDSA** (courbe secp256k1) et **EdDSA / Ed25519**
écrites _from scratch_ à des fins pédagogiques, comparées à la bibliothèque [`cryptography`](https://cryptography.io),
puis utilisées dans une **blockchain pédagogique** à transactions signées. **Un seul point d'entrée : `python main.py`.**

> **Périmètre.** **A** : arithmétique modulaire, courbes, ECDSA, Ed25519 _from scratch_ (`crypto_layer/`). **B** : transactions
> signées, bibliothèque de référence (`reference/`), tests, benchmarks. **C** : blockchain (`blockchain/`). **D** : démonstrations
> de sécurité. **E** : évaluation des performances. Les bibliothèques ne servent que de **référence et de comparaison** : les
> signatures de la blockchain sont celles de `crypto_layer/`.

## Objectifs

1. Comprendre le fonctionnement interne d'ECDSA et d'Ed25519 en les écrivant à partir de zéro.
2. Respecter **RFC 6979** (nonce ECDSA déterministe) et **RFC 8032** (Ed25519).
3. Valider l'implémentation : vecteurs de test officiels, compatibilité croisée avec la
   bibliothèque, tests négatifs (messages modifiés, signatures falsifiées, clés incorrectes) et
   _test de mutation_ pour vérifier que les tests détectent réellement les erreurs.
4. Comparer performances, tailles de clés et de signatures.

## Architecture

```
Crypto_Project/
├── crypto_layer/              # Implémentation pédagogique (from scratch)
│   ├── __init__.py
│   ├── modular_arithmetic.py  # Arithmétique modulaire
│   ├── elliptic_curve.py      # Courbes de Weierstrass (secp256k1 + courbes pédagogiques) : loi affine, jacobienne, Shamir, table de G
│   ├── ecdsa.py               # ECDSA + RFC 6979 + low-S + encodages SEC1 / r||s / DER
│   └── eddsa.py               # Ed25519 (RFC 8032), coordonnées étendues, doublement dédié, table de B
├── reference/                 # Bibliothèque `cryptography` (primitives officielles, sans réimplémentation)
│   ├── __init__.py
│   ├── ecdsa_reference.py
│   └── eddsa_reference.py
├── tests/
│   ├── data/                  # Fichiers de vecteurs de test (Ed25519 et ECDSA secp256k1)
│   ├── test_modular_arithmetic.py
│   ├── test_elliptic_curve.py
│   ├── test_ecdsa.py
│   ├── test_eddsa.py
│   ├── test_official_vectors.py
│   ├── test_reference.py      # Compatibilité croisée scratch <-> bibliothèque
│   ├── test_fast_arithmetic.py # Arithmétique rapide (jacobienne, Shamir, tables) comparée à l'affine
│   └── test_main.py           # Menu unique (parties A/B) : rejets, secrets masqués
├── blockchain/                # PARTIE C : transactions signées, Merkle, Proof of Work, blocs, chaîne (voir plus bas)
├── cli/                       # Interface du menu unique : menus, saisies, secrets, démonstrations D, performances E,
│                              #   curve_modes.py = module « Opérations sur les courbes elliptiques »
├── tests_blockchain/          # Tests des parties C (blockchain) et de l'interface (cli)
├── benchmarks/
│   └── benchmark.py           # Benchmarks et fonctions de comparaison
├── tools/
│   ├── mutation_test.py             # Vérifie que les tests A/B détectent des bugs injectés
│   └── mutation_test_blockchain.py  # Idem pour C, D, E et l'interface (70 bugs injectés)
├── conftest.py                # Fichier pytest quasi vide : ajoute la racine du projet au sys.path
├── main.py                    # POINT D'ENTRÉE UNIQUE : menu principal (parties A à F, options 1 à 30)
├── demo_blockchain.py         # Compatibilité : délègue simplement à main.py (aucun menu propre)
├── requirements.txt
└── README.md
```

## Rôle de chaque fichier

| Fichier                                                                       | Rôle                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `crypto_layer/modular_arithmetic.py`                                          | Addition, soustraction, multiplication, division modulaires ; exponentiation rapide (square-and-multiply) ; PGCD ; Euclide étendu ; inverse modulaire. Validation des entrées, exception `ModularInverseError` si l'inverse n'existe pas.                                                                                                                                                                                                                                       |
| `crypto_layer/elliptic_curve.py`                                              | Classe générique `WeierstrassCurve(p, a, b)` (secp256k1 = une instance) : appartenance, addition, doublement, opposé, multiplication scalaire (affine de référence, jacobienne, Shamir `u1·P1 + u2·P2`, table de 2^i·G), cas particuliers (infini, points opposés, y = 0, coordonnées invalides → `InvalidPointError`, courbe singulière → `InvalidCurveError`). Le point à l'infini est `None`. Les fonctions du module (`point_add`, `scalar_mult`…) restent l'API secp256k1. |
| `crypto_layer/ecdsa.py`                                                       | Clés, SHA-256, nonce RFC 6979 (HMAC-SHA-256), signature `(r, s)` avec low-S, vérification stricte (bornes de r et s, validation de la clé publique), encodages de clé SEC1 et de signature r‖s / DER.                                                                                                                                                                                                                                                                           |
| `crypto_layer/eddsa.py`                                                       | Ed25519 : paramètres, addition de points complète (coordonnées étendues), doublement dédié, multiplication scalaire, `base_mult` (table de 2^i·B), conversions affine ↔ étendu, clamping, nonce déterministe, compression/décompression des points, signature, vérification (contrôle de S < L, de l'encodage des points et des points d'ordre faible).                                                                                                                         |
| `reference/ecdsa_reference.py`                                                | ECDSA via `cryptography` : clés, signature/vérification (DER, nonce RFC 6979 si disponible), import/export PEM et SEC1.                                                                                                                                                                                                                                                                                                                                                         |
| `reference/eddsa_reference.py`                                                | Ed25519 via `cryptography` : clés, signature/vérification, import/export brut et PEM.                                                                                                                                                                                                                                                                                                                                                                                           |
| `benchmarks/benchmark.py`                                                     | Mesures de temps (moyenne, médiane, écart-type, minimum), tailles, rapports, et `compare_implementations()` : contrôles de conformité scratch ↔ bibliothèque.                                                                                                                                                                                                                                                                                                                   |
| `tools/mutation_test.py`                                                      | Injecte 48 bugs (formules affines et jacobiennes, Shamir, tables de base, Ed25519, module de courbes du menu), un par un, dans une copie du projet et vérifie que les tests échouent.                                                                                                                                                                                                                                                                                           |
| `main.py`                                                                     | Point d'entrée unique (arguments `--difficulty`, `--auto`), force l'UTF-8 sous Windows.                                                                                                                                                                                                                                                                                                                                                                                         |
| `cli/menus.py`                                                                | Menu principal A–F piloté par des données (une option = une vraie fonction).                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cli/secrets.py`                                                              | Visibilité des secrets (option 27) : avertissement, confirmation, consultation temporaire.                                                                                                                                                                                                                                                                                                                                                                                      |
| `cli/crypto_modes.py`, `cli/tx_modes.py`, `cli/chain_modes.py`, `cli/info.py` | Options 1 et 2–6, 7–9, 11–16, 28–29.                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `cli/curve_modes.py`                                                          | Option 30, « Opérations sur les courbes elliptiques » : saisie de la courbe, des points et du scalaire, puis toutes les opérations applicables en une seule exécution (voir ci-dessous).                                                                                                                                                                                                                                                                                        |
| `cli/security_demos.py`, `cli/performance.py`                                 | Partie D (options 17–21) et partie E (options 22–26).                                                                                                                                                                                                                                                                                                                                                                                                                           |

## Partie C — Blockchain avec transactions signées ECDSA et EdDSA

```
blockchain/
├── errors.py        # exceptions (BlockchainError et sous-classes)
├── utils.py         # JSON canonique, SHA-256, validations strictes (hex minuscule, entiers)
├── signatures.py    # adaptateurs ECDSA / EdDSA au-dessus de crypto_layer (aucune crypto réimplémentée)
├── transaction.py   # Transaction : sérialisation déterministe, sign / verify, TX_ID
├── wallet.py        # Wallet : détient la clé privée EN MÉMOIRE seulement, crée des transactions signées
├── merkle_tree.py   # module Merkle indépendant : racine, preuve d'inclusion, vérification
├── proof_of_work.py # PoW pédagogique (zéros hexadécimaux en tête), nombre de tentatives et durée
├── block.py         # Block + bloc Genesis + contrôles d'intégrité
└── blockchain.py    # Blockchain : mempool, minage, validation atomique des blocs, sauvegarde
main.py              # point d'entrée UNIQUE (menu A–F) ; demo_blockchain.py = simple compatibilité
tests_blockchain/    # tests de la partie C et de l'interface
tools/mutation_test_blockchain.py   # test de mutation de la partie C et de l'interface
```

**Lancer l'application** : `python main.py` (menu ; option `--difficulty N`, de 1 à 5, 3 par défaut).
**Scénario automatique d'origine, sans menu** : `python main.py --auto` (ou option 10 du menu).
**Lancer les tests** : `python -m pytest` (tout) ou `python -m pytest tests_blockchain`.

### Conventions retenues

- **Adresse** = SHA-256(`"TYPE:"` + octets de la clé publique), 64 hex minuscules. `sender` d'une
  transaction = clé publique en hexadécimal (ECDSA : 33 octets SEC1 compressé ; EdDSA : 32 octets
  RFC 8032) ; `recipient` = adresse.
- **Nonce de compte** : commence à **0**. Une transaction doit porter _exactement_ le nonce courant du
  compte, qui augmente de 1 à chaque transaction confirmée. Les erreurs distinguent « nonce déjà
  consommé » (rejeu / double dépense) et « trou dans la séquence ».
- **Message signé** = préfixe de domaine + JSON canonique de `{version, sender, recipient, amount,
nonce, timestamp, signature_type}`. La signature n'en fait pas partie ; `signature_type` en fait
  partie. **TX_ID** = SHA-256 de tous les champs, signature comprise.
- **chain_id (optionnel, anti-rejeu inter-chaînes)** : identifiant de chaîne = hash du Genesis. S'il est présent, il fait partie du message signé ; une chaîne le refuse s'il diffère du sien, et `enforce_chain_id=True` l'exige. Absent, le message signé est **identique** à l'ancien format (signatures et TX_ID inchangés). Les transactions créées par le menu portent toujours le `chain_id`.
- **Anti-malléabilité** : hexadécimal strictement minuscule ; ECDSA exige low-S ; EdDSA en vérification
  stricte (S < L, points d'ordre faible refusés).
- **Merkle** : feuille = SHA-256(0x00 ‖ TX_ID), nœud = SHA-256(0x01 ‖ gauche ‖ droite) ; niveau impair :
  **le dernier hash est dupliqué**. Faiblesse connue : `[a,b,c]` et `[a,b,c,c]` ont la même racine ; la
  chaîne la neutralise en **rejetant toute transaction en double**. Racine vide = SHA-256(b"").
- **Bloc** : le hash couvre l'en-tête (index, timestamp, previous_hash, merkle_root, nonce de minage,
  difficulty, empreinte des allocations). Genesis : index 0, previous_hash = 64 zéros, difficulté 0.
- **Règles de chaîne** : difficulté fixe imposée par la chaîne (≥ 1) ; horodatages non décroissants ;
  **ni récompense de minage ni frais** (l'offre totale reste constante) ; soldes = allocations du
  Genesis + transactions validées, jamais saisis à la main.
- **Validation d'un bloc** (ordre : du moins coûteux au plus coûteux) : index, previous_hash, hash
  recalculé, difficulté et PoW, racine de Merkle, format des transactions, signatures, doublons, nonces,
  soldes, double dépense. Elle s'applique à une **copie** de l'état : un bloc invalide ne laisse
  **aucune** trace (atomicité). `validate_chain()` recalcule tout depuis le Genesis.
- **Clés privées** : jamais stockées dans les transactions, blocs ou fichiers de la chaîne, jamais
  affichées par la démonstration.

### Périmètre et limites de l'implémentation

Cette application est un prototype pédagogique destiné à
l'étude des signatures ECDSA et EdDSA et à leur intégration
dans une blockchain expérimentale. Elle ne constitue pas
une solution destinée à gérer de véritables fonds.

Les principales limites de l'implémentation sont les suivantes :

- **Consensus :** le mécanisme PoW est simplifié et ne prend pas
  en charge un réseau distribué, les forks ou la règle de la
  chaîne la plus longue.

- **Persistance :** la mempool n'est pas conservée après
  l'arrêt de l'application.

- **Intégrité initiale :** la vérification du Genesis repose
  sur la connaissance de son empreinte de référence.

- **Implémentation cryptographique :** les primitives développées
  dans `crypto_layer/` ne garantissent pas une exécution à
  temps constant et ne sont donc pas destinées à un usage
  cryptographique en production.

Ces limites définissent le périmètre pédagogique du projet
et constituent des pistes d'amélioration pour une éventuelle
version distribuée et renforcée.

Cette blockchain est **purement pédagogique, jamais pour de vrais fonds**. En particulier :

- **PoW simplifiée** : difficulté fixe, un seul mineur, pas de règle de la chaîne la plus longue, pas de
  réseau, pas de consensus, pas de gestion des forks.
- Rejeu inter-chaînes : une transaction signée **sans** `chain_id` reste rejouable sur une autre chaîne ayant les mêmes comptes. La protection existe (`chain_id` signé + `enforce_chain_id`) mais n'est active que si on l'utilise (le menu l'utilise).
- Les horodatages ne sont pas comparés à l'horloge réelle (seulement à celui du bloc précédent).
- La mempool n'est pas sauvegardée ; elle revérifie les signatures à chaque ajout (lent si elle est grande).
- La confiance repose sur le hash du Genesis (`genesis_hash`) : il faut le connaître pour détecter un
  Genesis remplacé en bloc.
- Les primitives de `crypto_layer/` ne sont pas à temps constant (voir « Limites connues »).

## Application interactive (menu unique)

`python main.py` ouvre un menu principal **court** (5 parties). Choisir une partie ouvre son sous-menu, dont la numérotation
repart de 1 ; `0` ramène au menu principal (et quitte depuis le menu principal). Après une action, on reste dans le sous-menu.
`cli/` ne contient **aucune logique cryptographique ni de blockchain** : il pose les questions, appelle `crypto_layer`,
`reference` et `blockchain` (qui appliquent toutes les règles), et explique le résultat en français.

```
========================================================
 BLOCKCHAIN ECDSA / EdDSA — PROJET ARMO — M1 SSI
========================================================

  1. COUCHE CRYPTOGRAPHIQUE
  2. GESTION ET EXPÉRIMENTATION DE LA BLOCKCHAIN
  3. DÉMONSTRATIONS DE SÉCURITÉ
  4. ÉVALUATION DES PERFORMANCES
  5. PARAMÈTRES ET INFORMATIONS

  0. Quitter
========================================================
```

Contenu des sous-menus (numérotation **locale**) :

| Menu principal                                 | Sous-menu                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Couche cryptographique                      | 1 Arithmétique modulaire · 2 Opérations sur les courbes elliptiques · 3 Algorithmes cryptographiques (sous-menu à numéros 2 à 9 : ECDSA / secp256k1 : 2 Générer une paire de clés · 3 Signer · 4 Vérifier ; Ed25519 (EdDSA, RFC 8032) : 5 Générer · 6 Signer · 7 Vérifier ; ANALYSE : 8 Comparer scratch / bibliothèque · 9 Benchmarks)                                                                                                                                |
| 2. Gestion et expérimentation de la blockchain | 1 Démonstration automatique · 2 Créer une nouvelle blockchain · 3 Consulter les blockchains existantes · 4 Sélectionner une blockchain · 5 Gérer une blockchain (sous-menu « GESTION DE LA BLOCKCHAIN », BLOCKCHAIN ACTIVE : nom : 1 Consulter les comptes et les soldes · 2 Gestion des transactions (créer/signer/soumettre · vérifier · mempool · historique · rejeu) · 3 Miner un bloc · 4 Vérifier l'intégrité · 5 Exporter en JSON) · 6 Supprimer une blockchain |
| 3. Démonstrations de sécurité                  | 1 Réutilisation du nonce ECDSA · 2 Biais du nonce ECDSA · 3 Malléabilité et Low-S · 4 Attaque par rejeu · 5 Sécurité du nonce EdDSA                                                                                                                                                                                                                                                                                                                                    |
| 4. Évaluation des performances                 | 1 Mesures rapides · 2 Mesures complètes · 3 Comparaison des performances · 4 Tailles des clés et signatures · 5 Débit de validation de la blockchain                                                                                                                                                                                                                                                                                                                   |
| 5. Paramètres et informations                  | 1 Afficher temporairement les clés privées · 2 Informations sur le projet · 3 Informations sur l'environnement et les bibliothèques                                                                                                                                                                                                                                                                                                                                    |

Dans ce README, « option N » est le numéro de référence (registre interne `menus.ACTIONS`, 1 à 31) d'une fonction ;
à l'écran, on la retrouve par « partie » puis « numéro local » (ex. option 14 « Miner un bloc » = menu 2, entrée 5 ; option 8 « Vérifier une transaction » = menu 2, entrée 4, sous-entrée 2).

| Option      | Ce qu'elle fait                                                                                                                                                                                                                                                                                          |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1           | +, −, ×, aᵇ, pgcd, Bézout, a⁻¹, a / b modulo n                                                                                                                                                                                                                                                           |
| 2, 5        | Générer une paire de clés ECDSA / Ed25519 : clé privée facultative (saisie masquée, 64 hex), Entrée = génération aléatoire ; affichage de la clé publique, de l'empreinte et de sa validité (les anciens sous-menus de gestion `mode_ecdsa_keys` / `mode_eddsa_keys` restent dans `cli/crypto_modes.py`) |
| 3, 4, 6, 36 | Signer (3 ECDSA, 6 Ed25519 ; clés générées au besoin) et vérifier (4 ECDSA, 36 Ed25519) : message modifié, bit inversé, signature r‖s ou DER collée, clé publique collée. Signature mal formée, clé invalide : refus sans plantage                                                                       |
| 37          | Contrôles de conformité scratch ↔ bibliothèque et tailles                                                                                                                                                                                                                                                |
| 38          | Benchmarks : temps d'exécution (mesures rapides)                                                                                                                                                                                                                                                         |
| 7           | Créer, signer **et soumettre** une transaction (avec `chain_id`)                                                                                                                                                                                                                                         |
| 8           | Vérifier une transaction (historique ou JSON d'export collé) avec l'implémentation du projet **et** la bibliothèque de référence ; altérations simulées sur une copie                                                                                                                                    |
| 9           | Historique (fiches verticales) : confirmée (bloc), en attente, refusée                                                                                                                                                                                                                                   |
| 10          | Scénario d'origine reproductible (chaîne isolée, clés fictives ; comptes **Yacine, Sara, Ahmed, Manel**, noms propres à cette démonstration)                                                                                                                                                             |
| 11          | Création d'une **nouvelle** blockchain, **automatique** (2 à 10 comptes) ou **manuelle** (noms, algorithme, clé générée ou importée, soldes, difficulté), avec un nom unique. Une création n'écrase **jamais** une blockchain existante (10 blockchains au maximum)                                      |
| 12          | Comptes en **fiches verticales** (nom, algorithme, adresse et clé publique complètes, solde, nonce suivant) — **jamais de clé privée**                                                                                                                                                                   |
| 13          | Mempool (fiches verticales). Nonce automatique de la création = nonce confirmé + transactions en attente. Option 31 : test de rejeu                                                                                                                                                                      |
| 14          | Minage ; liste des transactions retirées de la mempool si elles sont devenues invalides                                                                                                                                                                                                                  |
| 15          | Vérification complète depuis le Genesis ; test d'altération sur une **copie**                                                                                                                                                                                                                            |
| 16          | Export JSON (confirmation avant écrasement, relecture et revalidation immédiates)                                                                                                                                                                                                                        |
| 17–21       | Partie D                                                                                                                                                                                                                                                                                                 |
| 22–26       | Partie E                                                                                                                                                                                                                                                                                                 |
| 27          | Consultation temporaire des secrets (regroupés par blockchain)                                                                                                                                                                                                                                           |
| 32–35       | Consulter les blockchains (nom, comptes, blocs, en attente), sélectionner, gérer la blockchain active, supprimer (confirmation par saisie du nom exact)                                                                                                                                                  |
| 28, 29      | Informations projet / environnement (Python, OS, versions, répétitions, date)                                                                                                                                                                                                                            |

### Plusieurs blockchains indépendantes (partie 2)

Menu « Gestion et expérimentation » : 1 Démonstration automatique, 2 Créer une nouvelle blockchain, 3 Consulter les blockchains
existantes, 4 Sélectionner une blockchain, 5 Gérer une blockchain, 6 Supprimer une blockchain. Le sous-menu
« GESTION DE LA BLOCKCHAIN » (ligne « BLOCKCHAIN ACTIVE : nom ») propose : 1 comptes et soldes, 2 Gestion des transactions, 3 Miner un bloc, 4 Vérifier l'intégrité
(vérification directe, test d'altération sur copie en option), 5 Export JSON (blockchain active seulement, fichier
`blockchain_export_<nom>.json`).

Indépendance : `cli.session.Workspace` contient un dictionnaire identifiant → `Session`. Chaque `Session` possède sa propre
`Blockchain` (chaîne, mempool, difficulté, `chain_id`), ses comptes et portefeuilles, son historique de transactions et sa
dernière transaction. Il n'existe aucune variable globale de blockchain ; `App.session` renvoie la session active du
Workspace. Changer d'active ne copie ni ne modifie rien ; supprimer l'active ne laisse aucune référence (plus d'active tant
qu'on n'en sélectionne pas une). La démonstration automatique utilise toujours sa propre chaîne isolée.

### Transactions dépendantes (partie C)

La mempool est revalidée dans l'ordre contre l'état confirmé. Exemple testé : A possède 20 ; B envoie 30 à A (parent), puis A
envoie 30 à C (enfant). Dans l'ordre parent → enfant le bloc est valide et l'offre totale reste constante ; l'enfant seul est
refusé (solde), un bloc avec l'enfant avant le parent est rejeté **atomiquement** ; si le parent devient invalide, l'enfant
est retiré avec la mention du motif ; pas de double dépense avec des fonds « en attente ».

### Export JSON (`armo-edu-chain/v2`)

`Blockchain.save` / option 16. Les transactions exportées ont des noms explicites :

| Champ                          | Contenu                                                             |
| ------------------------------ | ------------------------------------------------------------------- |
| `version`                      | version du format de transaction                                    |
| `tx_id`                        | SHA-256 du contenu complet (recalculé et **vérifié à l'import**)    |
| `sender_address`               | adresse dérivée de la clé publique (vérifiée à l'import)            |
| `sender_public_key`            | clé publique hex (ECDSA 33 octets compressé, EdDSA 32 octets)       |
| `recipient_address`            | adresse du destinataire                                             |
| `amount`, `nonce`, `timestamp` | entiers                                                             |
| `signature_type`, `signature`  | `ECDSA` (r‖s brut, 64 octets) ou `EdDSA` (64 octets), hex minuscule |
| `chain_id`                     | présent seulement si la transaction a été signée pour une chaîne    |

Le fichier contient aussi `chain_id`, `enforce_chain_id`, les allocations du Genesis et les blocs ; **ni clé privée ni mempool**.
La sérialisation canonique signée (`sender`, `recipient`…) est **inchangée** : seule la forme d'export est explicite. Les
fichiers `armo-edu-chain/v1` restent lisibles.

### Couche cryptographique : trois modules

Le menu 1 regroupe la couche cryptographique en **3 modules** : _Arithmétique modulaire_ (inchangé),
_Opérations sur les courbes elliptiques_ (nouveau) et _Algorithmes cryptographiques_ (sous-menu qui regroupe, sans
modification, les cinq fonctionnalités existantes : clés ECDSA, clés Ed25519, signature/vérification ECDSA et Ed25519,
comparaison avec la bibliothèque). Ces cinq fonctions sont exactement celles de `cli/crypto_modes.py`.

**Opérations sur les courbes elliptiques** (`cli/curve_modes.py`, affichages dans `cli/curve_lessons.py`) : on choisit la
courbe : **1 secp256k1 (ECDSA)** ou **2 Ed25519 (EdDSA)** (seules courbes proposées), puis un menu : 1 Appartenance d'un point à
la courbe · 2 Addition P + Q · 3 Doublement · 4 Point opposé · 5 Multiplication scalaire kP · 6 Toutes les opérations en une
fois (ancien résumé, conservé) · 7 Changer de courbe · 8 Démo k·G (voir ci-dessous). Les paramètres de la courbe (équation, p, a et b ou d, point de base G, ordre n) sont affichés après le choix. On ne saisit **jamais de coordonnées** : chaque point est défini par un entier (P = k1·G, Q = k2·G), il est donc toujours sur la courbe.

**Addition P + Q** (entrée 2, `cli/curve_demos.py`) : on choisit **ECDSA** ou **EdDSA**, puis une **courbe jouet** (calcul
détaillé en trois étapes) ou la **vraie courbe** (coordonnées de 256 bits de P, Q et P + Q). On saisit deux entiers k ; le
résultat est vérifié par P + Q = (k1 + k2)·G. Ce choix est indépendant de la courbe du menu.

|       | Courbe jouet                                    | Étapes                        | Vraie courbe |
| ----- | ----------------------------------------------- | ----------------------------- | ------------ |
| ECDSA | y² = x³ + 2x + 2 mod 17, G = (5, 1), n = 19     | λ (corde ou tangente), x₃, y₃ | secp256k1    |
| EdDSA | -x² + y² = 1 + 2x²y² mod 29, B = (2, 22), L = 7 | t = d·x₁·x₂·y₁·y₂, x₃, y₃     | Edwards25519 |

Exemples avec k = 2 et k = 3 : (6, 3) + (10, 6) = (9, 16) = 5·G ; (20, 19) + (18, 3) = (9, 19) = 5·B.

**Démo k·G** (entrée 8) : Double-and-Add bit par bit sur la courbe jouet de Weierstrass ; sur secp256k1, résultat et nombre
de doublements et d'additions. Le premier bit initialise R = G et ne compte pas comme une opération.

- **Petites courbes (p < 2^64)** (proposées dans le menu uniquement par les entrées 2 et 8) : présentation par étapes, en décimal, calculée à partir des valeurs saisies : étape 1
  pente λ (numérateur, dénominateur, inverse modulaire, λ), étape 2 x3, étape 3 y3, résultat, vérification. Le doublement
  utilise λ = (3x² + a)/(2y) ; la multiplication scalaire détaille le Double-and-Add.
- **Grandes courbes (secp256k1, Ed25519)** : coordonnées **complètes** en hexadécimal (`0x` + 64 chiffres), résultats finaux
  et vérification « P + Q = (k1 + k2)·G » réellement calculée.
- **Vérifications** : « CORRECT » n'est affiché que si les contrôles ont réussi (étapes recalculées = bibliothèque ; résultat sur
  la courbe ; Double-and-Add affine de référence ; multiplication à base fixe ; additions successives pour les petites courbes).
- **Cas particuliers** : point hors courbe, coordonnées invalides ou hors [0, p−1], point à l'infini (`O`), points opposés,
  doublement avec y = 0, scalaire nul ou négatif, multiple de l'ordre, inverse modulaire inexistant : message clair,
  « Opération NON EFFECTUÉE » si aucun calcul n'a eu lieu, jamais de plantage.
- **Chaque famille utilise ses propres formules** : Weierstrass (opposé (x, −y), neutre = point à l'infini) ; Edwards tordue
  pour Ed25519 (opposé (−x, y), neutre (0, 1), addition unifiée) : jamais de formule de Weierstrass sur Ed25519.

```
--- ADDITION DE DEUX POINTS ---                (courbe y² = x³ + 2x + 2 mod 17, P = (5, 1), Q = (6, 3))
Étape 1 : pente λ   ...   λ : 2 × 1 ≡ 2 (mod 17)
Étape 2 : abscisse x3 ... x3 = 2² - 5 - 6 ≡ 10 (mod 17)
Étape 3 : ordonnée y3 ... y3 = 2(5 - 10) - 1 ≡ 6 (mod 17)
Résultat : P + Q = (10, 6)          Vérification : P + Q = (10, 6) : CORRECT
```

### Affichage des comptes, transactions et blocs

Les informations longues (adresses, clés publiques, TX_ID, signatures, hash) sont affichées en **fiches verticales**
(`Console.card`) : une ligne par champ, valeur **complète**, jamais tronquée, quel que soit le nombre de comptes. Les
tableaux horizontaux ne subsistent que pour des données courtes (altérations simulées, mesures de performance).

### Noms des comptes et séparation démonstration / blockchain personnalisée

La démonstration automatique (menu 2, entrée 1 ; `python main.py --auto`) utilise ses propres comptes (Yacine, Sara, Ahmed,
Manel) sur une chaîne **isolée** : elle ne lit ni ne modifie la blockchain active. Tous les affichages (comptes, mempool,
historique, minage, vérification) lisent `app.session`, c'est-à-dire la blockchain active et les noms réellement saisis.
La configuration automatique d'une blockchain nomme ses comptes « Compte 1 », « Compte 2 »... (noms neutres) ; le menu
Paramètres classe les clés des démonstrations de sécurité à part, comme « clés FICTIVES ».

### Partie D — démonstrations de sécurité (options 17 à 21)

Chaque démonstration s'exécute réellement sur des clés **fictives** et affiche cinq étapes : **[1/5] Principe, [2/5] Scénario
d'attaque, [3/5] Résultat obtenu, [4/5] Contre-mesure, [5/5] Résultat après protection**. Les secrets retrouvés ne sont pas
affichés : ils sont consultables par l'option 27.

17. **Nonce réutilisé** : nonce puis clé retrouvés, vérifiés avec la clé publique de la victime, fonds volés sur une chaîne de test ; avec RFC 6979 la même formule échoue.
18. **Nonce biaisé** : recherche exhaustive d'un nonce de 16 bits, nonces liés `k2 = k1 + 1` ; avec RFC 6979 la recherche ne trouve rien et la formule échoue. Les attaques par réseaux euclidiens (biais partiel) ne sont **pas implémentées**.
19. **Malléabilité** : `(r, s)` et `(r, n−s)` valides, TX_ID différent, variante refusée par la règle low-S. Ed25519 : la variante `(R, S+L)` est refusée par `S < L` ; c'est une règle de forme canonique **différente** de low-S, pas strictement équivalente.
20. **Rejeu** : registre naïf vidé ; rejet dans la blockchain ; nouveau TX_ID avec nonce consommé, nonces passé et futur refusés ; **rejeu inter-chaînes** (deux chaînes aux Genesis différents) possible sans `chain_id`, bloqué avec `chain_id` signé, et `enforce_chain_id` refuse les transactions sans `chain_id`.
21. **Nonce EdDSA** : déterminisme, nonce recalculé, signeur défectueux (nonce réutilisé → secret retrouvé). Mesure de temps de `k·B` donnée **à titre indicatif** : elle montre que notre code n'est pas à temps constant, elle ne prouve pas qu'une attaque par canal temporel soit praticable.

### Partie E — évaluation des performances (options 22 à 26)

Méthodologie (corrigée suite à une anomalie observée : scénario mixte plus rapide qu'EdDSA seul) :

- **Rien n'est écrit en dur ni ajusté** ; tout est mesuré à chaque exécution et accompagné de l'environnement (date, Python, OS, version de `cryptography`, profil, répétitions, nombre de transactions).
- **Primitives** (KeyGen / Sign / Verify) mesurées séparément, Python pédagogique vs bibliothèque ; les répétitions diffèrent (rapide 5/100, complet 30/1000) parce que le Python est bien plus lent.
- **Débit de validation** = `n_tx / secondes` mesurées sur `Blockchain.validate_chain()` d'une chaîne Genesis + 1 bloc **déjà construite** (génération de clés, création de transactions et minage exclus). La validation comprend chaînage, hash, PoW, Merkle, signature de chaque transaction, nonces, soldes, doublons.
- **Équité** : les trois scénarios (ECDSA seul, EdDSA seul, mixte) ont le même nombre de transactions, 2 expéditeurs, mêmes montants et destinataire ; répartition vérifiée (20 ECDSA / 20 EdDSA / 10 + 10 en profil complet) ; chacun appelle `verify_signature` exactement une fois par transaction (compté hors mesure).
- **Protocole** : échauffement, plusieurs tours, **ordre des scénarios tiré au hasard à chaque tour**, ramasse-miettes désactivé pendant la mesure ; moyenne, **médiane**, écart-type, min, max, temps individuels affichés ; valeurs aberrantes (règle de Tukey) **signalées mais jamais supprimées** ; avertissement si le coefficient de variation dépasse 15 % ; contrôle de cohérence : la médiane du mixte doit être proche de la moyenne de celles d'ECDSA seul et d'EdDSA seul (tolérance 25 %).
- **Tailles** avec le format indiqué : ECDSA r‖s brut 64 o (format de la blockchain), ECDSA DER variable (mesuré, non utilisé par la chaîne), Ed25519 64 o ; clé publique ECDSA compressée 33 o, Ed25519 32 o. DER et brut ne sont jamais comparés sans le dire.
- **Conclusions automatiques prudentes** : calculées sur la machine et l'exécution courantes, sans prétendre à une supériorité universelle ; aucune conclusion si un contrôle échoue.

#### Résultats mesurés (profil complet, 20 transactions, exécuté après l'optimisation de l'arithmétique)

Environnement : Linux 6.18 x86_64 (conteneur cloud), Python 3.13.18, `cryptography` 51.0.1, 15 tours, 3 échauffements. **Ces valeurs sont celles d'UNE exécution sur UNE machine ; relancez l'option 23 pour obtenir les vôtres.**

| Scénario (20 tx) | Moyenne ms | Médiane ms | Écart-type | tx/s (médiane) |
| ---------------- | ---------- | ---------- | ---------- | -------------- |
| ECDSA seul       | 57.8       | 57.7       | 0.6        | 346.7          |
| EdDSA seul       | 68.1       | 67.9       | 0.7        | 294.4          |
| Mixte (10 + 10)  | 63.2       | 62.9       | 1.2        | 318.1          |

Contrôles d'équité réussis ; médiane mixte 62.9 ms contre 62.8 ms attendus (écart 0,1 %). Le programme a signalé 1 valeur aberrante (EdDSA seul) et 2 (mixte), conservées dans les statistiques. Avec l'arithmétique optimisée, **ECDSA seul est ici un peu plus rapide qu'EdDSA seul** (l'inverse de la version précédente, où ECDSA affine était ~6 fois plus lent) : la conclusion automatique suit les mesures, aucun sens n'est figé. Primitives (moyennes, ms, voir `benchmarks/benchmark.py`) : ECDSA scratch 0.55 / 0.61 / 1.77 (KeyGen / Sign / Verify), Ed25519 scratch 0.50 / 0.94 / 2.13, bibliothèque ECDSA 0.27 / 0.27 / 0.26, bibliothèque Ed25519 0.028 / 0.027 / 0.088.

**À propos de l'anomalie signalée (mixte plus rapide qu'EdDSA seul).** Elle **n'a pas pu être reproduite** ici, ni avec l'ancien protocole (ordre fixe, 5 répétitions) ni avec le nouveau : les trois scénarios faisaient déjà le même travail (une vérification par transaction). Hypothèse, **non démontrée** : bruit système sur votre machine (fréquence CPU, charge) combiné à l'ordre fixe des mesures. Le protocole a donc été corrigé (ordre aléatoire, médiane, aberrantes, contrôles) plutôt que les résultats ajustés ; si l'anomalie réapparaît, le programme affichera l'avertissement d'incohérence ou d'instabilité correspondant.

## Technologies

Python ≥ 3.9 (développé et testé avec **Python 3.13**), `cryptography` (référence), `pytest` (tests).
Le code pédagogique n'utilise que la bibliothèque standard (`hashlib`, `hmac`, `secrets`).

## Installation

```bash
cd Crypto_Project
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell : .venv\Scripts\Activate.ps1
pip install -r requirements.txt    # ou : python -m pip install -r requirements.txt
```

Si l'erreur `ModuleNotFoundError: No module named 'cryptography'` apparaît, les dépendances ne sont
pas installées dans l'interpréteur que vous utilisez : exécutez `python -m pip install -r requirements.txt`.

## Exécution

```bash
python main.py                    # menu principal unique (parties A à F)
python main.py --difficulty 4     # difficulté de Proof of Work par défaut (1 à 5, défaut 3)
python main.py --auto             # scénario automatique de la partie C, sans menu
python demo_blockchain.py         # compatibilité : délègue à main.py
python -m pytest -q               # tests
```

Le programme force l'UTF-8 sur la console (utile sous Windows PowerShell). Fin de saisie (Ctrl+D / Ctrl+Z) ou Ctrl+C
au prompt : sortie propre ; Ctrl+C pendant une opération longue : retour au menu.

### Visibilité des secrets (politique centralisée)

| Élément                                                                          | Affichage                                                                     |
| -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Clés privées, graines Ed25519, scalaire secret, préfixe de nonce, nonces secrets | **masqués partout**, par défaut et en permanence                              |
| Clés publiques, adresses, empreintes                                             | visibles                                                                      |
| Saisie d'une clé privée importée                                                 | masquée (`getpass`), jamais réaffichée, jamais citée dans un message d'erreur |

**Menu 6, entrée 1 (option 27) — « Afficher temporairement les clés privées »** : avertissement → confirmation explicite (taper `AFFICHER`)
→ liste des secrets en mémoire (session A/B, comptes de la blockchain, secrets _fictifs_ retrouvés par les démonstrations D)
→ on choisit un secret ou « tous » → à la fin, retour au menu : « tous les secrets sont de nouveau masqués ». Il n'existe
**aucun état global « secrets visibles »** : l'ancien mode DEBUG et la variable `CRYPTO_DEBUG` ont été supprimés
(`CRYPTO_DEBUG` est ignorée, avec une note à l'écran). Les clés privées ne sont jamais dans un bloc, une transaction ni un
export JSON. Ce n'est pas un stockage sûr : la mémoire du processus et l'historique du terminal ne sont pas protégés.

## Tests

```bash
python -m pytest -v        # ou simplement : pytest
```

**995 tests** : 359 pour la couche cryptographique (`tests/`, dont `test_fast_arithmetic.py` : équivalence arithmétique rapide / affine) et 636 pour la blockchain, les démonstrations, les performances et l'interface (`tests_blockchain/`, dont `test_cli_curves.py` et `test_cli_restructure.py`) et l'interface (`tests_blockchain/` : Merkle, transactions, blocs/PoW, chaîne, mélange ECDSA+EdDSA, transactions dépendantes, `chain_id` et export JSON, menus et saisies simulés, secrets et option 27, démonstrations D et contre-mesures, statistiques/équité/profils de la partie E, lancement réel de `python main.py` en sous-processus). Les tests A/B couvrent notamment :

- **Opérations de base** : arithmétique modulaire (comparée à `pow`, `math.gcd`), loi de groupe de
  secp256k1 (comparée à OpenSSL comme oracle), cas limites (point à l'infini, points opposés, y = 0, k = 0, k = n).
- **Vecteurs officiels** : RFC 8032 §7.1 et suite de référence Ed25519 (clé publique **et** signature
  identiques octet par octet) ; RFC 6979 annexe A.2.5 (nonce, courbe P-256, valide l'algorithme de
  génération du nonce) ; vecteurs ECDSA secp256k1/SHA-256 au format NIST SigGen.
- **Tests négatifs** : message modifié, bit inversé dans r, s, R, S, clé publique, mauvaise clé,
  signatures mal formées, valeurs hors bornes (r, s ≥ n, s + n), S ≥ L (malléabilité), encodages non
  canoniques, points hors courbe, clé publique = point à l'infini, points d'ordre faible.
- **Compatibilité croisée** : signature scratch vérifiée par la bibliothèque et réciproquement ;
  mêmes clés publiques pour les mêmes clés privées ; signatures Ed25519 identiques ; signatures
  ECDSA RFC 6979 identiques à celles d'OpenSSL lorsque la version installée le permet.
- **Courbes elliptiques** : `tests_blockchain/test_cli_curves.py` (valeurs vérifiées à la main sur y² = x³ + 2x + 3 mod 97, 2G de secp256k1 connu, formules Edwards ≠ Weierstrass, point d'ordre 2, saisies invalides, exécution unique sans sous-menu d'opérations).
- **Menu** : non-divulgation des secrets, saisies invalides, rejet des signatures falsifiées (`tests/test_main.py`) ; option 27 et re-masquage (`tests_blockchain/test_cli_main_menu.py`).

### Test de mutation

(Parties C, D, E et interface : `python tools/mutation_test_blockchain.py 4` injecte 70 bugs : nonce, solde, signature, PoW, Merkle, atomicité, `chain_id`, mempool, import d'export, confirmation de l'option 27, contrôles d'équité et ordre aléatoire de la partie E, etc.)

Réussir des tests ne prouve pas qu'ils détectent les erreurs. `tools/mutation_test.py` injecte
48 bugs réalistes (borne de s supprimée, clamping faux, validation de clé publique retirée, formule de
la courbe fausse, etc.) et vérifie que la suite de tests échoue à chaque fois :

```bash
python tools/mutation_test.py 2       # 2 processus en parallèle, 2 à 4 minutes
```

Résultat obtenu : voir la section _Résultats de validation_ ci-dessous.

## Benchmarks

```bash
python benchmarks/benchmark.py            # complet : 30 répétitions scratch, 1000 bibliothèque
python benchmarks/benchmark.py --fast     # rapide
python benchmarks/benchmark.py --repeat 100
```

Pour chaque opération : un échauffement non compté, puis N répétitions chronométrées
(`time.perf_counter`) ; le programme affiche la moyenne, la médiane, l'écart-type et le minimum, les
rapports scratch / bibliothèque, le coût des briques de base et la distribution réelle des tailles de
signatures DER.

### Exemple de résultats mesurés

Mesure réelle, complète, sur la machine de développement (machine virtuelle Linux, Python 3.13.18,
`cryptography` 51.0.1, 30 répétitions from scratch / 1000 bibliothèque). **Vos chiffres seront différents** : seuls les ordres de grandeur comptent.

| Implémentation       | KeyGen (ms) | Signature (ms) | Vérif. (ms) | Clé publ. (o) | Signature (o) |
| -------------------- | ----------: | -------------: | ----------: | ------------: | ------------: |
| ECDSA from scratch   |       0,549 |          0,613 |       1,770 |            33 |      64 (r‖s) |
| ECDSA bibliothèque   |       0,271 |          0,273 |       0,261 |            33 |      71 (DER) |
| Ed25519 from scratch |       0,501 |          0,935 |       2,128 |            32 |            64 |
| Ed25519 bibliothèque |       0,028 |          0,027 |       0,088 |            32 |            64 |

_Moyennes. Mesure faite après l'optimisation ; avant (coordonnées affines) ECDSA scratch valait ≈ 17,7 / 22,0 / 40,5 ms._

**Interprétation.**

- Le from scratch est **de 2 à 34 fois plus lent** que la bibliothèque selon l'opération (ECDSA ≈ ×2 en
  KeyGen/Sign, ≈ ×7 en vérification ; Ed25519 ≈ ×18 à ×34) : OpenSSL est en C/assembleur avec
  arithmétique de corps spécialisée, alors que notre code manipule des entiers Python.
- **Optimisation réalisée** : ECDSA utilisait des coordonnées affines (une inversion modulaire par
  addition) sans précalcul. Il utilise maintenant des coordonnées **jacobiennes** (une seule inversion à
  la fin), une table précalculée des 2^i·G (KeyGen, signature) et l'**astuce de Shamir** pour u₁·G + u₂·Q
  (vérification) : vérification ≈ 23 fois plus rapide (40,5 → 1,8 ms). Ed25519 gagne un doublement
  dédié et une table des 2^i·B. Résultat : ECDSA scratch est désormais un peu plus rapide
  qu'Ed25519 scratch dans cette implémentation (l'inverse de la version précédente). Ce n'est **pas**
  une propriété générale des deux algorithmes : la bibliothèque OpenSSL reste bien plus rapide pour Ed25519.
- La vérification ECDSA combine les deux multiplications en une seule passe de doublements ; elle reste
  plus coûteuse qu'une signature (≈ 3 fois).
- **Tailles** : une signature Ed25519 fait toujours 64 octets. Une signature ECDSA fait toujours 64
  octets en format brut r‖s, mais **70 à 72 octets le plus souvent (parfois 69) en DER**, format de la
  bibliothèque : r et s sont codés comme des entiers de longueur minimale, avec un octet `00` de
  signe lorsque leur bit de poids fort vaut 1. Notre variante low-S garantit s < n/2, donc s n'a jamais
  cet octet : le DER du from scratch fait au plus 71 octets.

## Choix de conception importants

- **ECDSA** : nonce **déterministe RFC 6979** (jamais aléatoire, jamais réutilisé pour deux messages
  différents) ; **low-S** appliqué à la signature (la vérification accepte aussi high-S par défaut,
  `require_low_s=True` pour le refuser) ; `verify` ne lève jamais d'exception : il répond `True` ou
  `False`. Les bornes 1 ≤ r, s ≤ n − 1 et la validité de la clé publique sont toujours contrôlées.
- **Ed25519** : `verify` contrôle les longueurs, la décompression canonique de A et R, **S < L** et
  utilise l'équation avec cofacteur 8·S·B = 8·R + 8·k·A (RFC 8032). Le paramètre `strict=True`
  (par défaut) **refuse en plus les clés publiques A et les points R d'ordre faible** (divisant 8) ;
  sans cela, la « signature » (R = neutre, S = 0) serait valide pour tout message avec A = neutre.
  Ce contrôle supplémentaire est un durcissement : la RFC 8032 ne l'impose pas, donc certaines
  bibliothèques peuvent accepter des signatures que ce code refuse en mode strict.
- **Pas de dépendance cachée** : le from scratch n'utilise pas `pow(a, -1, n)`, `math.gcd` ni
  `cryptography` ; ces fonctions n'apparaissent que dans les tests, comme oracles de comparaison.

## Limites connues de l'implémentation pédagogique

**À ne pas utiliser en production.**

- **Pas de temps constant** : branches et durées dépendant du secret (Double-and-Add, Euclide
  étendu pour l'inversion, comparaisons d'entiers). Vulnérable aux attaques par canaux auxiliaires
  (temps d'exécution, cache). Ce n'est pas démontré constant, et c'est faux dans l'implémentation actuelle.
- Les secrets ne sont pas effacés de la mémoire (impossible de façon fiable en Python).
- Aucun audit de sécurité externe ; pas de protection contre les attaques par injection de fautes.
- Performances : jacobien + Shamir + table pour G (ECDSA) et table pour B (Ed25519), mais toujours
  des entiers Python (pas de fenêtrage, pas d'endomorphisme GLV, Ed25519 `k·A` sans optimisation).
- Ed25519 « pur » uniquement (pas Ed25519ctx ni Ed25519ph). Le mode strict est plus sévère que la RFC
  (voir plus haut).
- Le hash est fixé : SHA-256 pour ECDSA, SHA-512 pour Ed25519.
- Les fichiers de `tests/data/` portent des en-têtes indiquant leur origine (suite de référence
  Ed25519 de Bernstein et al. ; jeu de vecteurs ECDSA du projet `cryptography`). Leur provenance n'a pas
  pu être revérifiée en ligne ; en revanche leur **validité mathématique est vérifiée par les tests**
  eux-mêmes (une signature Ed25519 déterministe doit être reproduite à l'octet près ; une signature ECDSA
  doit se vérifier avec Q = d·G).
- Le test de mutation ne couvre pas tout : 1 des 48 mutants survit car il est **équivalent**
  (le comportement observable est identique, la vérification redondante étant rattrapée plus loin).
- Testé sous **Python 3.13 / Linux** ; non testé sous Windows ou macOS par l'auteur (le code n'utilise
  aucune fonction spécifique à un système, et `main.py` force l'UTF-8 pour l'affichage ; le lancement a été testé en simulant une console non UTF-8).

## Résultats de validation

Résultats réellement obtenus pour cette version (Linux, Python 3.13.18) :

| Vérification                                                    | Résultat                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `python -m pytest` (suite complète)                             | **995 tests exécutés, 995 réussis, 0 échec** (359 dans `tests/`, 636 dans `tests_blockchain/`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `python tools/mutation_test.py` (A/B)                           | **46 mutants tués sur 48**. Les 2 survivants sont équivalents : n° 9 (point à l'infini, rattrapé en aval) et n° 30 (doublement jacobien avec y = 0 : la formule générale donne déjà Z = 0, donc l'infini)                                                                                                                                                                                                                                                                                                                                                                                |
| `python tools/mutation_test_blockchain.py` (C, D, E, interface) | **79 mutants tués sur 80** ; le survivant n° 33 (revalidation de la mempool sans copie d'état) est équivalent (`apply_transaction` ne modifie l'état qu'après tous ses contrôles). Les 80 mutants ont été lancés en une exécution (75 tués) ; les 4 mutants nouveaux restants ont été relancés après ajout de `test_cli_restructure.py` et `test_cli_curves.py` à la liste des tests de l'outil et tués. Un test de performance, sensible à la charge, peut « tuer » à tort un mutant quand plusieurs processus tournent en parallèle : relancer avec 1 processus pour un verdict fiable |
| `python main.py`                                                | lancement testé en sous-processus (stdin simulé, console non UTF-8) : menu, accès aux parties A–F, sortie propre, `--auto`, arguments invalides                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Option 6 / `compare_implementations()`                          | 15 contrôles de conformité sur 15 réussis                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Option 23 (profil complet)                                      | exécutée ; résultats dans la partie E ci-dessus                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Installation dans un environnement virtuel vierge               | voir le rapport de livraison                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
