package tn.supcom.tupletrace.domain;

import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.lang.ArchRule;
import jakarta.witness.JakartaWitness;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Le domaine reste en Java pur : il peut utiliser JDBC (java.sql, javax.sql, fournis par le JDK),
 * mais aucune API Jakarta ni aucun autre module du projet. Le module QIM, la sécurité et l'API
 * dépendent du domaine, jamais l'inverse.
 */
class DomainArchitectureTest {
    private static final ArchRule PURE_JAVA = noClasses().should().dependOnClassesThat()
            .resideInAnyPackage("jakarta..", "javax.persistence..", "javax.ws.rs..", "javax.ejb..",
                    "javax.enterprise..", "javax.inject..", "javax.annotation.security..",
                    "tn.supcom.tupletrace.qim..", "tn.supcom.tupletrace.security..", "tn.supcom.tupletrace.api..")
            .because("le domaine ne dépend d'aucune API Jakarta ni d'un autre module (décision D3)");

    @Test
    void productionCodeDependsOnNoJakartaApi() {
        var production = new ClassFileImporter().importPath(Path.of("target", "classes"));
        assertTrue(production.containPackage("tn.supcom.tupletrace.domain.dataset.jdbc"), "les dépôts sont analysés");
        PURE_JAVA.check(production);
    }

    @Test
    void detectsAnAccidentalJakartaDependency() {
        var witness = new ClassFileImporter().importClasses(JakartaDependent.class);
        assertThrows(AssertionError.class, () -> PURE_JAVA.check(witness));
    }

    /** Témoin : une classe qui utiliserait une API Jakarta doit être signalée. */
    private record JakartaDependent(JakartaWitness dependency) {}
}
