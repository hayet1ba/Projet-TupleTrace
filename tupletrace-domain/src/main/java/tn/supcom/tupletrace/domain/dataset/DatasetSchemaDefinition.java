package tn.supcom.tupletrace.domain.dataset;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;

/**
 * Ensemble des colonnes d'une version de schéma. Les attributs sont gardés triés par attribute_id ;
 * identifiants et noms sont uniques (noms comparés sans tenir compte de la casse, comme l'index V10),
 * et au moins une colonne est la clé stable.
 *
 * <p>Ce n'est pas le schéma du moteur QIM (tupletrace-qim dépend de ce module, pas l'inverse) :
 * la conversion se fait dans la couche service.
 */
public record DatasetSchemaDefinition(int schemaVersion, List<DatasetAttribute> attributes) {
    public static final int MAX_ATTRIBUTES = 64;

    public DatasetSchemaDefinition {
        if (schemaVersion < 1) {
            throw new IllegalArgumentException("version de schéma ≥ 1");
        }
        if (attributes == null || attributes.isEmpty() || attributes.size() > MAX_ATTRIBUTES) {
            throw new IllegalArgumentException("un schéma compte de 1 à " + MAX_ATTRIBUTES + " colonnes");
        }
        var sorted = new ArrayList<DatasetAttribute>(attributes.size());
        for (var attribute : attributes) {
            if (attribute == null) {
                throw new IllegalArgumentException("colonne nulle");
            }
            sorted.add(attribute);
        }
        sorted.sort(Comparator.comparingInt(DatasetAttribute::attributeId));
        var ids = new HashSet<Integer>();
        var names = new HashSet<String>();
        boolean hasKey = false;
        for (var attribute : sorted) {
            if (!ids.add(attribute.attributeId()) || !names.add(attribute.name().toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("identifiant ou nom de colonne en double (attribut "
                        + attribute.attributeId() + ")");
            }
            hasKey |= attribute.role() == AttributeRole.CLE;
        }
        if (!hasKey) {
            throw new IllegalArgumentException("aucune colonne CLE");
        }
        attributes = List.copyOf(sorted);
    }
}
