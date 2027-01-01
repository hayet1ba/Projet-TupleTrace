-- Align stored metadata with DatasetAttribute and the finite Java BigDecimal domain.
-- Validate existing rows atomically. Inconsistent rows require reconciliation.
ALTER TABLE tt.dataset_attribute
    ADD CONSTRAINT dataset_attribute_decimal_pair CHECK (
        data_type = 'DECIMAL' OR (decimal_precision IS NULL AND decimal_scale IS NULL)
    ),
    ADD CONSTRAINT dataset_attribute_finite_marking CHECK (
        tolerance < 'Infinity'::numeric
        AND (step IS NULL OR step < 'Infinity'::numeric)
    );
