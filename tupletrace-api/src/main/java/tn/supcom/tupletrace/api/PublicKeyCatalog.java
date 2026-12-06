package tn.supcom.tupletrace.api;

import jakarta.data.repository.Repository;
import org.hibernate.annotations.processing.SQL;
import java.util.List;
import java.util.UUID;

@Repository
public interface PublicKeyCatalog {
    // Use PostgreSQL statement time even inside a long-running JTA transaction.
    @SQL("""
            SELECT key_id FROM tt.signing_key_version
             WHERE purpose='ACCESS_TOKEN' AND organization_id IS NULL
               AND store_alias='paseto-' || cast(key_id as text)
               AND (status='ACTIVE' OR (status='VERIFY_ONLY' AND verify_until > statement_timestamp()))
             ORDER BY version
            """)
    List<UUID> publishedIds();
}
