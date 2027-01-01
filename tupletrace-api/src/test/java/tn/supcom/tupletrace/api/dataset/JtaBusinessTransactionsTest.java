package tn.supcom.tupletrace.api.dataset;

import jakarta.transaction.Status;
import jakarta.transaction.SystemException;
import jakarta.transaction.UserTransaction;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JtaBusinessTransactionsTest {
    private final List<String> calls = new ArrayList<>();
    private final SystemException commitFailure = new SystemException("commit outcome unknown");
    private final SystemException cleanupFailure = new SystemException("cleanup unavailable");
    private boolean failCommit;
    private String failDuringCleanup;

    private final JtaBusinessTransactions service = new JtaBusinessTransactions(
            stub(UserTransaction.class, (object, method, parameters) -> {
                String name = method.getName();
                calls.add(name);
                return switch (name) {
                    case "begin" -> null;
                    case "commit" -> {
                        if (failCommit) throw commitFailure;
                        yield null;
                    }
                    case "getStatus" -> {
                        if (name.equals(failDuringCleanup)) throw cleanupFailure;
                        yield Status.STATUS_ACTIVE;
                    }
                    case "rollback" -> {
                        if (name.equals(failDuringCleanup)) throw cleanupFailure;
                        yield null;
                    }
                    default -> throw new AssertionError(method);
                };
            }),
            stub(DataSource.class, (object, method, parameters) -> {
                assertEquals("getConnection", method.getName());
                return stub(Connection.class, (connection, operation, args) -> {
                    assertEquals("close", operation.getName());
                    calls.add("close");
                    return null;
                });
            }));

    private static <T> T stub(Class<T> type, java.lang.reflect.InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }

    @Test
    void committedWorkReturnsWithoutAnAdditionalCoordinatorCall() throws Exception {
        failDuringCleanup = "getStatus";
        assertEquals("committed", service.run(db -> "committed"));
        assertEquals(List.of("begin", "close", "commit"), calls);
    }

    @Test
    void unavailableStatusDoesNotMaskUncertainCommit() {
        failCommit = true;
        failDuringCleanup = "getStatus";
        var failure = assertThrows(BusinessTransactions.OutcomeUnknownException.class,
                () -> service.run(db -> "published"));
        assertSame(commitFailure, failure.getCause());
        assertEquals(List.of(cleanupFailure), List.of(failure.getSuppressed()));
        assertEquals(List.of("begin", "close", "commit", "getStatus"), calls);
    }

    @Test
    void failedRollbackDoesNotMaskUncertainCommit() {
        failCommit = true;
        failDuringCleanup = "rollback";
        var failure = assertThrows(BusinessTransactions.OutcomeUnknownException.class,
                () -> service.run(db -> "published"));
        assertSame(commitFailure, failure.getCause());
        assertEquals(List.of(cleanupFailure), List.of(failure.getSuppressed()));
        assertEquals(List.of("begin", "close", "commit", "getStatus", "rollback"), calls);
    }

    @Test
    void failedWorkKeepsOriginalErrorAndAttemptsRollbackWithoutCommitting() {
        var original = new SQLException("fixture work failure");
        failDuringCleanup = "rollback";
        var failure = assertThrows(SQLException.class, () -> service.run(db -> { throw original; }));
        assertSame(original, failure);
        assertEquals(List.of(cleanupFailure), List.of(failure.getSuppressed()));
        assertEquals(List.of("begin", "close", "getStatus", "rollback"), calls);
    }
}
