package tn.supcom.tupletrace.api;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;

@Entity
@Table(schema = "tt", name = "signing_key_version")
public class SigningKeyVersion {
    @Id
    @Column(name = "key_id")
    private UUID id;
}
