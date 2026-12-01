-- Close the distribution audit namespaces for new events, like dataset_event_kind.
-- Preserve append-only historical entries from formerly unrestricted namespaces.
ALTER TABLE tt.audit_event
    ADD CONSTRAINT distribution_event_kind CHECK (
        split_part(event_type, '_', 1) NOT IN ('DISTRIBUTION','RECIPIENT','DOWNLOAD','COPY','REGISTRY')
        OR event_type IN (
            'DISTRIBUTION_PREPARED','DISTRIBUTION_VALIDATED','DISTRIBUTION_FAILED','DISTRIBUTION_REVOKED',
            'RECIPIENT_REGISTERED','RECIPIENT_REVOKED','DOWNLOAD_LINK_CREATED',
            'COPY_DOWNLOADED','COPY_DOWNLOAD_REFUSED','REGISTRY_CORRECTION',
            'DOWNLOAD_SUCCEEDED','DOWNLOAD_FAILED'
        )
    ) NOT VALID;
