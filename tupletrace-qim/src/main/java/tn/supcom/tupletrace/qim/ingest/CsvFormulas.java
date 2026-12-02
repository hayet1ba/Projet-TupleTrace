package tn.supcom.tupletrace.qim.ingest;

/**
 * Neutralisation des formules dans un CSV exporté (SR-INT-03, CA-04) : un tableur exécute une
 * cellule qui commence par {@code = + - @}, une tabulation ou un retour chariot.
 *
 * <p>Règle réversible :
 * <ul>
 *   <li>{@link #neutralize} : si le texte commence par l'un de ces caractères <b>ou par une
 *       apostrophe</b>, on ajoute une apostrophe devant ; sinon on ne change rien ;</li>
 *   <li>{@link #restore} : si le texte commence par une apostrophe, on en retire une.</li>
 * </ul>
 * Préfixer aussi les textes qui commencent déjà par une apostrophe rend la règle bijective :
 * {@code restore(neutralize(s)) == s} pour toute chaîne. Elle ne s'applique qu'aux en-têtes et aux
 * colonnes TEXT et CATEGORY ; un nombre ou une date n'est jamais touché (« -12.5 » reste « -12.5 »).
 */
public final class CsvFormulas {
    public static final char PREFIX = '\'';

    private CsvFormulas() {}

    public static boolean needsPrefix(String text) {
        if (text.isEmpty()) {
            return false;
        }
        return switch (text.charAt(0)) {
            case '=', '+', '-', '@', '\t', '\r', PREFIX -> true;
            default -> false;
        };
    }

    public static String neutralize(String text) {
        return needsPrefix(text) ? PREFIX + text : text;
    }

    public static String restore(String text) {
        return !text.isEmpty() && text.charAt(0) == PREFIX ? text.substring(1) : text;
    }
}
