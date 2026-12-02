package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.distribution.NewCopy;
import tn.supcom.tupletrace.domain.distribution.RegistryEntry;
import tn.supcom.tupletrace.domain.distribution.ValidationSource;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Optional;
import java.util.UUID;

/** Accès à la base pour la validation et la révocation, sur la connexion de la transaction. */
interface ValidationStore {
    Optional<ValidationSource> source(Connection db, UUID organization, UUID distribution) throws SQLException;

    Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID dataset, int schemaVersion)
            throws SQLException;

    Optional<SigningKey> registryKey(Connection db, UUID organization) throws SQLException;

    void insertCopy(Connection db, NewCopy copy) throws SQLException;

    RegistryEntry appendCopy(Connection db, UUID organization, UUID copy, UUID actor) throws SQLException;

    RegistryEntry appendRevocation(Connection db, UUID organization, UUID distribution, UUID actor) throws SQLException;

    void insertSignature(Connection db, RegistryEntry entry, UUID keyId, byte[] signature) throws SQLException;

    boolean markValidated(Connection db, UUID organization, UUID distribution, UUID validator) throws SQLException;

    boolean markFailed(Connection db, UUID organization, UUID distribution, String failureCode) throws SQLException;

    boolean markRevoked(Connection db, UUID organization, UUID distribution, UUID actor) throws SQLException;

    void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target, UUID correlation)
            throws SQLException;

    static ValidationStore jdbc() {
        var validations = new ValidationRepository();
        var datasets = new DatasetRepository();
        return new ValidationStore() {
            @Override
            public Optional<ValidationSource> source(Connection db, UUID organization, UUID distribution)
                    throws SQLException {
                return validations.source(db, organization, distribution);
            }

            @Override
            public Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID dataset,
                                                            int schemaVersion) throws SQLException {
                return datasets.findSchema(db, organization, dataset, schemaVersion);
            }

            @Override
            public Optional<SigningKey> registryKey(Connection db, UUID organization) throws SQLException {
                return validations.activeRegistryKey(db, organization);
            }

            @Override
            public void insertCopy(Connection db, NewCopy copy) throws SQLException {
                validations.insertCopy(db, copy);
            }

            @Override
            public RegistryEntry appendCopy(Connection db, UUID organization, UUID copy, UUID actor) throws SQLException {
                return validations.appendCopy(db, organization, copy, actor);
            }

            @Override
            public RegistryEntry appendRevocation(Connection db, UUID organization, UUID distribution, UUID actor)
                    throws SQLException {
                return validations.appendRevocation(db, organization, distribution, actor);
            }

            @Override
            public void insertSignature(Connection db, RegistryEntry entry, UUID keyId, byte[] signature)
                    throws SQLException {
                validations.insertSignature(db, entry, keyId, signature);
            }

            @Override
            public boolean markValidated(Connection db, UUID organization, UUID distribution, UUID validator)
                    throws SQLException {
                return validations.markValidated(db, organization, distribution, validator);
            }

            @Override
            public boolean markFailed(Connection db, UUID organization, UUID distribution, String failureCode)
                    throws SQLException {
                return validations.markFailed(db, organization, distribution, failureCode);
            }

            @Override
            public boolean markRevoked(Connection db, UUID organization, UUID distribution, UUID actor)
                    throws SQLException {
                return validations.markRevoked(db, organization, distribution, actor);
            }

            @Override
            public void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target,
                              UUID correlation) throws SQLException {
                AuditTrail.append(db, who, event, target, correlation);
            }
        };
    }
}
