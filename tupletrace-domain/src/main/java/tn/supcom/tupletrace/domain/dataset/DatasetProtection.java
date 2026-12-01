package tn.supcom.tupletrace.domain.dataset;

import java.time.Instant;
import java.util.Objects;

/** Une protection enregistrée, avec sa date d'écriture en base. */
public record DatasetProtection(NewDatasetProtection content, Instant createdAt) {
    public DatasetProtection {
        Objects.requireNonNull(content, "protection");
        Objects.requireNonNull(createdAt, "date");
    }
}
