package tn.supcom.tupletrace.domain.dataset;

/** Rôle d'une colonne (cahier conceptuel §2.3), fixé côté serveur. */
public enum AttributeRole {
    /** Clé stable : jamais modifiée. */
    CLE,
    /** Jamais modifiée (identifiant, code, date, catégorie, montant exact). */
    INTERDIT,
    /** Numérique avec tolérance : peut porter un bit. */
    ELIGIBLE
}
