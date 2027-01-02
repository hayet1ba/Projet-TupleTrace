package tn.supcom.tupletrace.api;

import java.util.regex.Pattern;

/** JSON bodies are decoded as UTF-8. Do not silently accept a conflicting charset. */
public final class JsonMediaType {
    private static final Pattern JSON = Pattern.compile(
            "application/json(?:[ \\t]*;[ \\t]*charset[ \\t]*=[ \\t]*(?:utf-8|\"utf-8\"))?",
            Pattern.CASE_INSENSITIVE);

    private JsonMediaType() {}

    public static boolean accepts(String value) {
        return value != null && JSON.matcher(value.trim()).matches();
    }
}
