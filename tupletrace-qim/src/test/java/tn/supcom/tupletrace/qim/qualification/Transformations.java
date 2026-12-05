package tn.supcom.tupletrace.qim.qualification;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.function.UnaryOperator;

/**
 * Simulateur de transformations d'un extrait (README : « simulateur de transformations »), sur le jeu
 * synthétique {@code SyntheticSensors} : record_id, sensor_id, measured_on, temperature (pas 0,01),
 * humidity (pas 0,02), count (pas 1), note. Chaque transformation reçoit un CSV en texte et rend le CSV
 * transformé, avec une graine fixe : les mesures sont reproductibles.
 *
 * <p>Ce sont les modifications qu'un destinataire peut faire subir à des données avant de les publier :
 * extraire, réordonner, retoucher, arrondir, supprimer une colonne, diluer, dupliquer, changer d'échelle.
 */
public final class Transformations {
    private static final int TEMPERATURE = 3;
    private static final int HUMIDITY = 4;

    /** Une transformation nommée, pour les tableaux de mesures. */
    public record Transformation(String name, UnaryOperator<String> apply) {}

    private Transformations() {}

    /** Les transformations qualifiées, de la plus douce à la plus destructrice. */
    public static List<Transformation> catalogue(long seed) {
        return List.of(
                new Transformation("aucune (copie entière)", csv -> csv),
                new Transformation("lignes mélangées + colonnes permutées", csv -> permuteColumns(shuffle(csv, seed))),
                new Transformation("extrait 20 %", csv -> sample(csv, 0.20, seed)),
                new Transformation("extrait 5 %", csv -> sample(csv, 0.05, seed)),
                new Transformation("2 % des températures retouchées (+0,01)", csv -> edit(csv, 0.02, seed)),
                new Transformation("10 % des températures retouchées (+0,01)", csv -> edit(csv, 0.10, seed)),
                new Transformation("30 % des températures retouchées (+0,01)", csv -> edit(csv, 0.30, seed)),
                new Transformation("température et humidité arrondies à 0,1", Transformations::round),
                new Transformation("colonne temperature supprimée", csv -> dropColumn(csv, TEMPERATURE)),
                new Transformation("50 % de lignes inventées ajoutées", csv -> addFakeRows(csv, 0.50, seed)),
                new Transformation("10 % de lignes dupliquées et retouchées", csv -> duplicate(csv, 0.10, seed)),
                new Transformation("température et humidité × 1,1", Transformations::scale),
                new Transformation("attaque réaliste : 20 % + mélange + 2 % retouchés",
                        csv -> permuteColumns(shuffle(edit(sample(csv, 0.20, seed), 0.02, seed + 1), seed + 2))));
    }

    // ------------------------------------------------------------------------------------------ lignes

    /** Garde chaque ligne avec la probabilité {@code keep}. */
    public static String sample(String csv, double keep, long seed) {
        var random = new Random(seed);
        var lines = lines(csv);
        var out = new StringBuilder(lines.getFirst()).append('\n');
        for (int i = 1; i < lines.size(); i++) {
            if (random.nextDouble() < keep) {
                out.append(lines.get(i)).append('\n');
            }
        }
        return out.toString();
    }

    /** Garde exactement les {@code count} premières lignes après mélange. */
    public static String first(String csv, int count, long seed) {
        var lines = lines(csv);
        var rows = new ArrayList<>(lines.subList(1, lines.size()));
        Collections.shuffle(rows, new Random(seed));
        return join(lines.getFirst(), rows.subList(0, Math.min(count, rows.size())));
    }

    public static String shuffle(String csv, long seed) {
        var lines = lines(csv);
        var rows = new ArrayList<>(lines.subList(1, lines.size()));
        Collections.shuffle(rows, new Random(seed));
        return join(lines.getFirst(), rows);
    }

    /** Ajoute {@code share} × n lignes inventées : clés nouvelles, valeurs au hasard (dilution). */
    public static String addFakeRows(String csv, double share, long seed) {
        var random = new Random(seed);
        var lines = lines(csv);
        var rows = new ArrayList<>(lines.subList(1, lines.size()));
        int fake = (int) (rows.size() * share);
        for (int i = 0; i < fake; i++) {
            rows.add((10_000_000 + i) + ",S" + random.nextInt(20) + ",2026-01-01,"
                    + BigDecimal.valueOf(random.nextInt(-4_000, 6_001), 2).toPlainString() + ","
                    + BigDecimal.valueOf(random.nextInt(0, 10_001), 2).toPlainString() + ","
                    + random.nextInt(-50, 501) + ",fake-" + i);
        }
        Collections.shuffle(rows, random);
        return join(lines.getFirst(), rows);
    }

    /** Duplique {@code share} des lignes, la copie ayant une température retouchée (pk répétée). */
    public static String duplicate(String csv, double share, long seed) {
        var random = new Random(seed);
        var lines = lines(csv);
        var rows = new ArrayList<>(lines.subList(1, lines.size()));
        int count = rows.size();
        for (int i = 0; i < count; i++) {
            if (random.nextDouble() < share) {
                rows.add(addToTemperature(rows.get(i)));
            }
        }
        return join(lines.getFirst(), rows);
    }

    // ------------------------------------------------------------------------------------------ valeurs

    /** Ajoute 0,01 à la température de {@code share} des lignes : inverse la parité si elle porte un bit. */
    public static String edit(String csv, double share, long seed) {
        var random = new Random(seed);
        var lines = lines(csv);
        var out = new StringBuilder(lines.getFirst()).append('\n');
        for (int i = 1; i < lines.size(); i++) {
            out.append(random.nextDouble() < share ? addToTemperature(lines.get(i)) : lines.get(i)).append('\n');
        }
        return out.toString();
    }

    public static String round(String csv) {
        return mapDecimals(csv, value -> value.setScale(1, RoundingMode.HALF_EVEN).setScale(2, RoundingMode.UNNECESSARY));
    }

    public static String scale(String csv) {
        return mapDecimals(csv, value -> value.multiply(new BigDecimal("1.1")).setScale(2, RoundingMode.HALF_EVEN)
                .max(new BigDecimal("-999.99")).min(new BigDecimal("999.99")));
    }

    // ------------------------------------------------------------------------------------------ colonnes

    /** Ordre des colonnes changé (l'en-tête suit) : la détection lit les colonnes par leur nom. */
    public static String permuteColumns(String csv) {
        int[] order = {6, 3, 0, 5, 1, 4, 2};
        var lines = lines(csv);
        var out = new StringBuilder();
        for (var line : lines) {
            var fields = line.split(",", -1);
            out.append(String.join(",", Arrays.stream(order).mapToObj(i -> fields[i]).toList())).append('\n');
        }
        return out.toString();
    }

    public static String dropColumn(String csv, int column) {
        var out = new StringBuilder();
        for (var line : lines(csv)) {
            var fields = new ArrayList<>(List.of(line.split(",", -1)));
            fields.remove(column);
            out.append(String.join(",", fields)).append('\n');
        }
        return out.toString();
    }

    // ------------------------------------------------------------------------------------------ outils

    private static String addToTemperature(String line) {
        var fields = line.split(",", -1);
        if (!fields[TEMPERATURE].isEmpty()) {
            var value = new BigDecimal(fields[TEMPERATURE]).add(new BigDecimal("0.01"));
            fields[TEMPERATURE] = value.min(new BigDecimal("999.99")).toPlainString();
        }
        return String.join(",", fields);
    }

    private static String mapDecimals(String csv, UnaryOperator<BigDecimal> change) {
        var lines = lines(csv);
        var out = new StringBuilder(lines.getFirst()).append('\n');
        for (int i = 1; i < lines.size(); i++) {
            var fields = lines.get(i).split(",", -1);
            for (int column : new int[] {TEMPERATURE, HUMIDITY}) {
                if (!fields[column].isEmpty()) {
                    fields[column] = change.apply(new BigDecimal(fields[column])).toPlainString();
                }
            }
            out.append(String.join(",", fields)).append('\n');
        }
        return out.toString();
    }

    private static List<String> lines(String csv) {
        return List.of(csv.split("\n"));
    }

    private static String join(String header, List<String> rows) {
        var out = new StringBuilder(header).append('\n');
        rows.forEach(row -> out.append(row).append('\n'));
        return out.toString();
    }
}
