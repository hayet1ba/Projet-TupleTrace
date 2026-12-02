package tn.supcom.tupletrace.domain.distribution;

/** États d'une distribution (CdC §6.7, V14) : FAILED et REVOKED sont finaux. */
public enum DistributionState {
    PENDING,
    VALIDATED,
    FAILED,
    REVOKED
}
