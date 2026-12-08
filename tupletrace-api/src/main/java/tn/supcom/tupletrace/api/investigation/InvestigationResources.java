package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.qim.engine.MarkingKey;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;

/** Clés et stockage de l'enquête ; en production {@link InvestigationEnvironment}, en test des doublures. */
interface InvestigationResources {
    /** Clé de marquage de la protection, redérivée comme à la protection. À fermer après usage. */
    MarkingKey markingKey(InvestigationTarget target) throws IOException, GeneralSecurityException;

    /** Signataire des rapports (clé REPORT active). */
    ReportSigner reportSigner(SigningKey key) throws IOException, GeneralSecurityException;

    /** Clé publique du certificat REGISTRY d'alias {@code storeAlias}, pour revérifier une entrée. */
    PublicKey registryPublicKey(String storeAlias) throws IOException, GeneralSecurityException;

    /** Clé publique du certificat SEAL d'alias {@code storeAlias}, pour vérifier un sceau retrouvé. */
    PublicKey sealPublicKey(String storeAlias) throws IOException, GeneralSecurityException;

    /** Stockage chiffré où l'extrait est gardé le temps de l'enquête. */
    SegmentedAeadStore spoolStore();
}
