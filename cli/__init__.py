"""
Interface en ligne de commande de la blockchain ECDSA / EdDSA (menus interactifs).

Ce paquet ne contient AUCUNE logique cryptographique ni de blockchain : il appelle les paquets
``crypto_layer`` (parties A/B) et ``blockchain`` (partie C) et se limite aux saisies, aux affichages
et à l'orchestration.

    console.py         saisies validées et affichages (testable : entrées/sorties injectables)
    session.py         Session (une blockchain + ses comptes, historique) et Workspace (plusieurs blockchains indépendantes)
    workspace_modes.py lister, sélectionner et supprimer les blockchains ; garde « blockchain active »
    crypto_modes.py    couche cryptographique : arithmétique modulaire, clés, signatures, comparaison
    curve_modes.py     opérations sur les courbes elliptiques : menu des 5 opérations (secp256k1, Ed25519, Weierstrass)
    curve_lessons.py   affichage pédagogique : étapes décimales (petites courbes), hexadécimal complet (grandes courbes)
    curve_demos.py     addition P + Q (ECDSA ou EdDSA, courbe jouet ou vraie courbe) et k·G par Double-and-Add
    chain_modes.py     création, comptes, minage, vérification, export de la blockchain
    tx_modes.py        gestion des transactions : créer/signer/soumettre, vérifier, mempool, historique, rejeu
    security_demos.py  démonstrations d'attaques sur des clés fictives
    performance.py     mesures comparatives ECDSA / EdDSA
    auto_demo.py       démonstration automatique (Yacine, Sara, Ahmed, Manel ; chaîne isolée)
    menus.py           menu principal (5 parties) et sous-menus
"""
