package tn.supcom.tupletrace.qim.engine;

/**
 * Usage d'une sous-clé. Chaque décision du moteur a sa propre sous-clé HKDF : connaître le
 * résultat d'une décision (par exemple les lignes sélectionnées) n'apprend rien sur une autre
 * (par exemple les bits du filigrane).
 */
public enum KeyUsage {
    /** Une ligne est-elle marquée ? */
    SELECTION("sel"),
    /** Couche d'une ligne sélectionnée : filigrane, sceau ou empreinte. */
    LAYER("layer"),
    /** Colonne qui porte le bit. */
    COLUMN("col"),
    /** Bit du filigrane, identique sur toutes les copies. */
    WATERMARK("wm"),
    /**
     * Code d'empreinte d'une copie : la sous-clé Ki est dérivée avec l'id de la copie en plus
     * ({@link MarkingKey#copySubkey}), jamais stockée.
     */
    FINGERPRINT("fp"),
    /** Position, dans le code de 64 bits, du bit porté par une ligne de la couche FINGERPRINT. */
    FINGERPRINT_POSITION("fppos"),
    /** Position, dans le sceau codé, du bit porté par une ligne de la couche SEAL : HMAC(K_stg, pk) mod n. */
    SEAL_POSITION("stg"),
    /** Clé AES-256-GCM du sceau, K_seal (cahier conceptuel : HKDF(Km, "seal-enc" ∥ id_jeu ∥ version)). */
    SEAL_ENCRYPTION("seal-enc");

    private final String label;

    KeyUsage(String label) {
        this.label = label;
    }

    String label() {
        return label;
    }
}
