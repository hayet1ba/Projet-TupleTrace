package tn.supcom.tupletrace.domain.dataset;

import java.math.BigDecimal;
import java.util.Objects;

/**
 * Colonne d'un schéma de jeu, telle qu'elle est enregistrée dans tt.dataset_attribute.
 * Les contrôles reprennent les CHECK de V10 : un attribut invalide ne peut pas être construit,
 * et la base refuserait de toute façon de l'enregistrer.
 *
 * @param precision nombre total de chiffres, seulement pour DECIMAL (1 à 18)
 * @param scale     nombre de décimales, seulement pour DECIMAL (0 à precision)
 * @param tolerance écart maximal T ; 0 pour CLE et INTERDIT
 * @param step      pas δ ; seulement pour ELIGIBLE, avec 0 < δ ≤ T
 */
public record DatasetAttribute(int attributeId, String name, DataType type, Integer precision, Integer scale,
                               AttributeRole role, BigDecimal tolerance, BigDecimal step) {
    public static final int MAX_NAME_LENGTH = 200;

    public DatasetAttribute {
        if (attributeId < 1) {
            throw new IllegalArgumentException("attribute_id doit être ≥ 1");
        }
        Objects.requireNonNull(name, "nom");
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(role, "rôle");
        Objects.requireNonNull(tolerance, "tolérance");
        if (name.isEmpty() || name.length() > MAX_NAME_LENGTH || !name.equals(name.strip())
                || name.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("nom de colonne invalide (attribut " + attributeId + ")");
        }
        boolean decimal = type == DataType.DECIMAL;
        if (decimal != (precision != null && scale != null) || (!decimal && (precision != null || scale != null))) {
            throw new IllegalArgumentException("précision et échelle réservées au type DECIMAL (attribut " + attributeId + ")");
        }
        if (decimal && (precision < 1 || precision > 18 || scale < 0 || scale > precision)) {
            throw new IllegalArgumentException("DECIMAL(p,s) hors limites (attribut " + attributeId + ")");
        }
        if (tolerance.signum() < 0) {
            throw new IllegalArgumentException("tolérance négative (attribut " + attributeId + ")");
        }
        if (role == AttributeRole.ELIGIBLE) {
            if (!type.numeric() || tolerance.signum() <= 0 || step == null || step.signum() <= 0
                    || step.compareTo(tolerance) > 0) {
                throw new IllegalArgumentException("colonne ELIGIBLE invalide (attribut " + attributeId + ")");
            }
        } else if (tolerance.signum() != 0 || step != null) {
            throw new IllegalArgumentException("tolérance ou pas sur une colonne non marquable (attribut " + attributeId + ")");
        }
    }
}
