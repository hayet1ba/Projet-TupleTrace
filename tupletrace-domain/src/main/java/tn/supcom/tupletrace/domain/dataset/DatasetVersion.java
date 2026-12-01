package tn.supcom.tupletrace.domain.dataset;

import java.time.Instant;
import java.util.Objects;

/** Une version de contenu telle qu'elle est enregistrée dans tt.dataset_version. */
public record DatasetVersion(NewDatasetVersion content, Instant createdAt) {
    public DatasetVersion {
        Objects.requireNonNull(content, "contenu");
        Objects.requireNonNull(createdAt, "date");
    }
}
