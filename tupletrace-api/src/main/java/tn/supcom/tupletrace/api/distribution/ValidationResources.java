package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.domain.distribution.ValidationSource;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.qim.engine.MarkingKey;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Duration;

/** Clés, stockage et délai d'une validation ; assemblés depuis l'environnement en production. */
interface ValidationResources {
    /**
     * Clé de marquage Km de la PROTECTION : version {@code marking_key_version}, dérivée avec
     * l'organisation, le jeu et la version ORIGINAL, exactement comme lors de la protection. L'appelant
     * la ferme (effacement).
     */
    MarkingKey markingKey(ValidationSource source) throws IOException, GeneralSecurityException;

    /** Signataire de la clé REGISTRY active de l'organisation. */
    RegistrySigner signer(SigningKey key) throws IOException, GeneralSecurityException;

    /** Écriture des copies chiffrées. */
    CopyGenerator generator();

    /** Délai maximal avant la transaction finale (TT_VALIDATION_TIMEOUT_MINUTES, 30 par défaut). */
    Duration timeout();
}
