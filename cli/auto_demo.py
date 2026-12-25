"""
Scénario de démonstration automatique de la blockchain (mode 1 du menu, partie C).

Ce module contient le scénario d'origine de ``demo_blockchain.py`` (comptes nommés Yacine, Sara, Ahmed, Manel : ces
noms n'existent QUE dans cette démonstration, qui n'utilise jamais la blockchain active de la session) : deux paires de clés
(ECDSA et EdDSA), comptes et allocations, transactions signées, mempool, bloc mixte, Merkle, Proof of Work,
soldes, validation, puis trois attaques qui doivent échouer. Les clés privées ne sont JAMAIS affichées.
"""

from blockchain import (Blockchain, InvalidTransactionError, MerkleTree, Wallet, mine,
                        verify_merkle_proof)
from blockchain.utils import short


def run_demo(difficulty=3, out=print):
    """Exécute le scénario ; écrit via ``out`` ; retourne un dictionnaire de résultats (utilisé par les tests)."""
    res = {}

    def card(heading, fields):
        width = max(17, *(len(label) for label, _ in fields))
        out("=" * 40 + f"\n{heading}\n" + "=" * 40)
        for label, value in fields:
            out(f"{label:<{width}}: {value}")
        out("=" * 40)

    def title(text):
        out("\n" + "=" * 78 + f"\n {text}\n" + "=" * 78)

    # ---- 1 et 2 : paires de clés ------------------------------------------------------------
    title("1. Génération d'une paire de clés ECDSA (secp256k1)")
    yacine = Wallet("ECDSA")
    card("COMPTE : Yacine", [("Nom", "Yacine"), ("Algorithme", "ECDSA"), ("Adresse", yacine.address),
                             ("Clé publique", yacine.public_key_hex + "   (33 octets, SEC1 compressé)")])

    title("2. Génération d'une paire de clés EdDSA (Ed25519)")
    sara = Wallet("EdDSA")
    card("COMPTE : Sara", [("Nom", "Sara"), ("Algorithme", "EdDSA"), ("Adresse", sara.address),
                           ("Clé publique", sara.public_key_hex + "   (32 octets)")])
    out("Les deux formats de clé publique sont différents : chaque algorithme a sa sérialisation.")

    # ---- 3 : comptes et allocations ---------------------------------------------------------------
    title("3. Comptes et allocations initiales (bloc Genesis)")
    ahmed = Wallet("ECDSA")
    manel = Wallet("EdDSA")
    card("COMPTE : Ahmed", [("Nom", "Ahmed"), ("Algorithme", "ECDSA"), ("Adresse", ahmed.address),
                            ("Clé publique", ahmed.public_key_hex)])
    card("COMPTE : Manel", [("Nom", "Manel"), ("Algorithme", "EdDSA"), ("Adresse", manel.address),
                            ("Clé publique", manel.public_key_hex)])
    names = {yacine.address: "Yacine (ECDSA)", sara.address: "Sara (EdDSA)",
             ahmed.address: "Ahmed (ECDSA)", manel.address: "Manel (EdDSA)"}
    bc = Blockchain({yacine.address: 100, sara.address: 80, ahmed.address: 50}, difficulty=difficulty)

    def show_balances():
        for wallet in (yacine, sara, ahmed, manel):
            out(f"   {names[wallet.address]:<14} {bc.get_balance(wallet.address):>5}   "
                f"(prochain nonce attendu : {bc.get_nonce(wallet.address)})")

    out(f"Genesis : hash = {short(bc.genesis_hash, 20)}  | difficulté de la chaîne = {difficulty}")
    out("Soldes (calculés à partir du Genesis, jamais saisis par l'utilisateur) :")
    show_balances()
    res["initial_supply"] = bc.total_supply()

    # ---- 4 et 5 : transactions -----------------------------------------------------------------------
    title("4. Transaction signée avec ECDSA : Yacine -> Sara, 30")
    tx_ecdsa = yacine.create_transaction(sara.address, 30, nonce=0)
    out(f"{tx_ecdsa}\n   TX_ID = {tx_ecdsa.tx_id}\n   signature (r||s) = {short(tx_ecdsa.signature, 24)}")
    title("5. Transaction signée avec EdDSA : Sara -> Ahmed, 25")
    tx_eddsa = sara.create_transaction(ahmed.address, 25, nonce=0)
    out(f"{tx_eddsa}\n   TX_ID = {tx_eddsa.tx_id}\n   signature (R||S) = {short(tx_eddsa.signature, 24)}")
    out("signature_type fait partie du message signé : on ne peut pas changer d'algorithme après coup.")

    # ---- 6 : vérification ---------------------------------------------------------------------------------
    title("6. Vérification des deux signatures")
    res["ecdsa_ok"] = tx_ecdsa.verify_signature()
    res["eddsa_ok"] = tx_eddsa.verify_signature()
    out(f"Signature ECDSA valide : {res['ecdsa_ok']}\nSignature EdDSA valide : {res['eddsa_ok']}")

    # ---- 7 : mempool ---------------------------------------------------------------------------------------
    title("7. Ajout à la mempool")
    bc.add_transaction(tx_ecdsa)
    bc.add_transaction(tx_eddsa)
    out(f"Transactions en attente : {len(bc.mempool)}")

    # ---- 8 à 11 : bloc, Merkle, minage, ajout ------------------------------------------------------------
    title("8-11. Construction du bloc, racine de Merkle, Proof of Work, ajout à la chaîne")
    block, mining = bc.mine_pending_transactions()
    res["block"] = block
    out(f"Bloc mixte construit : {sum(t.signature_type == 'ECDSA' for t in block.transactions)} transaction ECDSA "
        f"+ {sum(t.signature_type == 'EdDSA' for t in block.transactions)} transaction EdDSA")
    out(f"Racine de Merkle : {block.merkle_root}")
    out(f"Proof of Work    : difficulté {block.difficulty} (hash commençant par {'0' * block.difficulty!r}) -> "
        f"{mining.attempts} tentatives, {mining.elapsed * 1000:.1f} ms, nonce de minage = {mining.nonce}")
    out("(PoW pédagogique simplifiée : difficulté fixe, un seul mineur, sans récompense.)")
    tree = MerkleTree(block.tx_ids())
    proof = tree.proof(1)
    res["merkle_proof_ok"] = verify_merkle_proof(tx_eddsa.tx_id, proof, block.merkle_root)
    out(f"Preuve de Merkle de la transaction EdDSA ({len(proof)} hash) valide : {res['merkle_proof_ok']}")

    # ---- 12 : informations --------------------------------------------------------------------------------------
    title("12. Informations du bloc et soldes actualisés")
    out(f"Bloc n°{block.index} | hash {block.hash}\n         previous_hash {block.previous_hash}")
    for tx in block.transactions:
        out(f"   {tx.signature_type:<5} {names[tx.sender_address]} -> {names[tx.recipient]} : {tx.amount}")
    show_balances()
    res["final_supply"] = bc.total_supply()
    out(f"Somme des soldes : {res['final_supply']} (inchangée : aucune création de monnaie)")

    # ---- 13 : validation -------------------------------------------------------------------------------------------
    title("13. Vérification de l'intégrité complète de la blockchain")
    res["chain_valid"] = bc.is_valid()
    out(f"Chaîne valide : {res['chain_valid']}")

    # ---- Attaques -------------------------------------------------------------------------------------------------------
    title("ATTAQUE 1 : transaction modifiée après sa signature")
    forged = yacine.create_transaction(ahmed.address, 10, nonce=1)
    forged.amount = 90                              # l'attaquant gonfle le montant
    res["tampered_signature_ok"] = forged.verify_signature()
    out(f"Montant changé de 10 à 90 : signature valide ? {res['tampered_signature_ok']}")
    try:
        bc.add_transaction(forged)
        res["tampered_rejected"] = False
    except InvalidTransactionError as exc:
        res["tampered_rejected"] = True
        out(f"Mempool : transaction REFUSÉE ({exc})")

    title("ATTAQUE 2 : rejeu d'une transaction déjà confirmée")
    try:
        bc.add_transaction(tx_ecdsa)
        res["replay_rejected"] = False
    except InvalidTransactionError as exc:
        res["replay_rejected"] = True
        out(f"Mempool : transaction REFUSÉE ({exc})")

    title("ATTAQUE 3 : modification d'un bloc déjà miné")
    victim = Blockchain.from_dict(bc.to_dict())     # copie : on garde la vraie chaîne intacte
    out(f"Copie de la chaîne valide ? {victim.is_valid()}")
    victim.chain[1].transactions[0].amount = 1      # l'attaquant réduit le montant d'une ancienne transaction
    res["tampered_chain_error"] = victim.validation_error()
    res["tampered_chain_valid"] = victim.is_valid()
    out("Montant de la transaction n°0 du bloc 1 modifié dans la copie.")
    out(f"Chaîne valide ? {res['tampered_chain_valid']}  -> {res['tampered_chain_error']}")
    out(f"La chaîne d'origine reste valide : {bc.is_valid()}")
    res["original_still_valid"] = bc.is_valid()

    title("ATTAQUE 3 bis : l'attaquant recalcule la racine de Merkle et re-mine le bloc")
    tampered = victim.chain[1]
    tampered.merkle_root = tampered.compute_merkle_root()       # racine mise à jour pour correspondre
    mine(tampered)                                              # nouvelle Proof of Work valide
    res["remined_error"] = victim.validation_error()
    out("Racine de Merkle et hash recalculés, Proof of Work refaite : le bloc est cohérent en interne.")
    out(f"Chaîne valide ? {victim.is_valid()}  -> {res['remined_error']}")
    out("Il n'est pas possible de refaire la signature de Yacine sans sa clé privée.")

    title("Fin de la démonstration")
    res["chain"] = bc
    return res
