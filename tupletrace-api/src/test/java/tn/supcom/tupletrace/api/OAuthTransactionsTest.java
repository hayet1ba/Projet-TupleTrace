package tn.supcom.tupletrace.api;

import jakarta.transaction.*;
import org.junit.jupiter.api.Test;
import javax.sql.DataSource;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class OAuthTransactionsTest {
    private final List<String> calls = new ArrayList<>();
    private final OAuthTransactions service = new OAuthTransactions();
    private int status = Status.STATUS_NO_TRANSACTION;
    private boolean failCommit;
    private boolean failStatus;
    private boolean failRollback;

    OAuthTransactionsTest() {
        service.transaction = (UserTransaction) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{UserTransaction.class}, (proxy,method,args) -> {
                    switch (method.getName()) {
                        case "begin" -> { calls.add("begin"); status = Status.STATUS_ACTIVE; }
                        case "commit" -> {
                            calls.add("commit");
                            status = Status.STATUS_NO_TRANSACTION;
                            if (failCommit) throw new RollbackException();
                        }
                        case "rollback" -> {
                            calls.add("rollback");
                            if (failRollback) throw new SystemException();
                            status = Status.STATUS_NO_TRANSACTION;
                        }
                        case "getStatus" -> {
                            if (failStatus) throw new SystemException();
                            return status;
                        }
                        default -> throw new AssertionError(method);
                    }
                    return null;
                });
        var connection = (Connection) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{Connection.class},
                (proxy, method, args) -> {
                    assertEquals("close", method.getName());
                    calls.add("close");
                    return null;
                });
        service.database = (DataSource) Proxy.newProxyInstance(getClass().getClassLoader(),new Class<?>[]{DataSource.class},
                (proxy, method, args) -> {
                    assertEquals("getConnection",method.getName());
                    assertEquals(Status.STATUS_ACTIVE,status);
                    return connection;
                });
    }

    @Test void returnsOnlyAfterJtaCommit() throws Exception {
        failStatus = true;
        assertEquals("result",service.run(db -> { calls.add("work"); return "result"; }));
        assertEquals(List.of("begin","work","close","commit"),calls);
    }

    @Test void preservesWorkFailureIfRollbackFails() {
        failRollback = true;
        var original = new SQLException();
        assertSame(original, assertThrows(SQLException.class, () -> service.run(db -> { throw original; })));
        assertEquals(1, original.getSuppressed().length);
        assertInstanceOf(SystemException.class, original.getSuppressed()[0]);
    }

    @Test void statusFailureCannotMaskFailedCommit() {
        failCommit = failStatus = true;
        var failure = assertThrows(RollbackException.class, () -> service.run(db -> "unpublished"));
        assertEquals(1, failure.getSuppressed().length);
        assertInstanceOf(SystemException.class, failure.getSuppressed()[0]);
    }

    @Test void rollsBackStorageFailure() {
        assertThrows(SQLException.class, () -> service.run(db -> { throw new SQLException(); }));
        assertEquals(List.of("begin","close","rollback"),calls);
    }

    @Test void completionFailureCannotReturnThePreparedResult() {
        failCommit = true;
        assertThrows(RollbackException.class, () -> service.run(db -> "unpublished"));
        assertEquals(List.of("begin","close","commit"),calls);
    }
}
