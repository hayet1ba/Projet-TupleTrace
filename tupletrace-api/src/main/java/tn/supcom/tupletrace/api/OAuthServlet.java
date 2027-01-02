package tn.supcom.tupletrace.api;

import jakarta.annotation.Resource;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;
import tn.supcom.tupletrace.security.VerifiedAccount;
import tn.supcom.tupletrace.security.oauth.*;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.sql.DataSource;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Exact servlet mappings keep authorization-server forms outside the resource-server API. */
@WebServlet(loadOnStartup = 1, urlPatterns = {"/api/oauth/authorize", "/api/oauth/interaction", "/api/oauth/token"})
public class OAuthServlet extends HttpServlet {
    private static final String INTERACTION = "/api/oauth/interaction";
    private static final String COOKIE = "__Host-tt-oauth";
    @Inject OAuthTransactions transactions;
    @Inject AccountDirectory directory;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    private PublicClientRegistry clients;
    private OAuthStore store;

    @Override public void init() {
        clients = OAuthCors.configuredClients();
        store = new OAuthStore(clients);
    }

    @Override protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("Pragma", "no-cache");
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
        res.setHeader(RequestCorrelation.HEADER, RequestCorrelation.current(req).toString());
        res.setCharacterEncoding("UTF-8");
        try {
            if (!req.isSecure()) { error(res, 400, "invalid_request"); return; }
            String route = req.getServletPath();
            if ("POST".equals(req.getMethod()) && (route.equals(INTERACTION) || route.equals("/api/oauth/token"))) {
                // Charge even requests which later fail parsing or roll back.
                if (route.equals("/api/oauth/token")) tokenCors(req,res);
                boolean allowed = transactions.run(db -> {
                    try (var q = db.prepareStatement("SELECT tt.permit_oauth_post(?)")) {
                        q.setString(1,route);
                        try (var rows = q.executeQuery()) { return rows.next() && rows.getBoolean(1); }
                    }
                });
                if (!allowed) {
                    res.setHeader("Retry-After","60");
                    error(res,429,"temporarily_unavailable");
                    return;
                }
            }
            if ("GET".equals(req.getMethod()) && route.equals("/api/oauth/authorize")) {
                authorize(req, res);
            } else if (route.equals(INTERACTION) && ("GET".equals(req.getMethod()) || "POST".equals(req.getMethod()))) {
                interaction(req, res);
            } else if (route.equals("/api/oauth/token") && "POST".equals(req.getMethod())) {
                token(req, res);
            } else {
                res.setHeader("Allow", route.equals(INTERACTION) ? "GET, POST"
                        : route.equals("/api/oauth/token") ? "POST" : "GET");
                error(res, 405, "invalid_request");
            }
        } catch (OAuthError.Failure refusal) {
            error(res, 400, refusal.error().wireName());
        } catch (java.sql.SQLException storage) {
            if ("TT429".equals(storage.getSQLState())) {
                res.setHeader("Retry-After", "60");
                error(res, 429, "temporarily_unavailable");
            } else error(res, 503, "temporarily_unavailable");
        } catch (BadRequest | IllegalArgumentException malformed) {
            error(res, 400, "invalid_request");
        } catch (Exception unavailable) {
            error(res, 503, "temporarily_unavailable");
        }
    }

    private void authorize(HttpServletRequest req, HttpServletResponse res) throws Exception {
        var p = parse(req.getQueryString());
        String client = one(p, "client_id"), uri = one(p, "redirect_uri");
        if (!clients.accepts(client, uri)) throw new BadRequest();
        OAuthStore.Interaction handle;
        try {
            handle = transactions.run(db -> store.begin(db, p));
        } catch (OAuthError.Failure refusal) {
            String state = OAuthRequests.responseState(p);
            redirect(res, uri + "?error=" + refusal.error().wireName() + (state == null ? "" : "&state=" + enc(state)));
            return;
        }
        cookie(res, handle.id() + "." + handle.binding().value(), 300);
        redirect(res, req.getContextPath() + INTERACTION);
    }

    private void interaction(HttpServletRequest req, HttpServletResponse res) throws Exception {
        if (req.getQueryString() != null) throw new BadRequest();
        var correlation = RequestCorrelation.current(req);
        var handle = handle(req.getCookies());
        var view = transactions.run(db -> store.view(db, handle));
        if (!clients.accepts(view.clientId(), view.redirectUri())) throw new BadRequest();
        boolean pending = view.phase().equals("PENDING");
        if (!pending && !view.phase().equals("AUTHENTICATED")) throw new BadRequest();
        String csrf = csrf(handle, view.phase());
        if ("GET".equals(req.getMethod())) {
            form(req, res, view, csrf, 200, "");
            return;
        }
        var fields = body(req);
        if (!MessageDigest.isEqual(csrf.getBytes(UTF_8), one(fields, "csrf").getBytes(UTF_8))) {
            error(res, 403, "access_denied");
            return;
        }
        String decision = one(fields, "action");
        if (decision.equals("deny")) {
            transactions.run(db -> { store.deny(db, handle);
                auditInteraction(db, handle, AuditTrail.ProtocolEvent.OAUTH_AUTHORIZATION_DENIED, correlation);
                return null; });
            cookie(res, "", 0);
            redirect(res, view.redirectUri() + "?error=access_denied&state=" + enc(view.state()));
        } else if (pending && decision.equals("login")) {
            String email = one(fields, "email");
            String otp = fields.containsKey("otp") ? one(fields, "otp") : "";
            if (otp.length() == 43 && !"profile".equals(view.scope())) {
                transactions.run(db -> {
                    AuditTrail.write(db, null, null, AuditTrail.ProtocolEvent.MFA_REFUSED, handle.id(), correlation);
                    return null;
                });
                form(req,res,view,csrf,401,"Connexion refusée.");
                return;
            }
            char[] password = one(fields, "password").toCharArray();
            try {
                var account = VerifiedAccount.verify(database, directory::loginMembership, email, password,
                        otp.isEmpty() ? null : otp, InetAddress.getByName(req.getRemoteAddr()), RequestCorrelation.current(req));
                boolean allowed = transactions.run(db -> {
                    store.authenticate(db, handle, account);
                    boolean mayGrant = AuthorizationService.canGrant(db, account.subject(), account.organization(), view.scope(), account.proof());
                    auditInteraction(db, handle, AuditTrail.ProtocolEvent.AUTHENTICATION_SUCCEEDED, correlation);
                    if (mayGrant) {
                        return true;
                    }
                    store.deny(db, handle);
                    auditInteraction(db, handle, AuditTrail.ProtocolEvent.OAUTH_AUTHORIZATION_DENIED, correlation);
                    return false;
                });
                if (!allowed) {
                    cookie(res, "", 0);
                    redirect(res, view.redirectUri() + "?error=access_denied&state=" + enc(view.state()));
                    return;
                }
            } catch (VerifiedAccount.Refusal refusal) {
                transactions.run(db -> {
                    AuditTrail.write(db, null, null, refusal.status() == 202 ? AuditTrail.ProtocolEvent.MFA_REQUIRED
                            : refusal.factorRejected() ? AuditTrail.ProtocolEvent.MFA_REFUSED : AuditTrail.ProtocolEvent.AUTHENTICATION_REFUSED, handle.id(), correlation);
                    return null;
                });
                form(req, res, view, csrf, refusal.status(), refusal.status() == 202 ? "Code de vérification requis." :
                        "Connexion refusée.");
                return;
            } finally {
                Arrays.fill(password, '\0');
            }
            redirect(res, req.getContextPath() + INTERACTION);
        } else if (!pending && decision.equals("allow")) {
            var code = transactions.run(db -> {
                tn.supcom.tupletrace.security.oauth.OAuthSecret issued;
                try {
                    issued = store.approve(db, handle);
                } catch (OAuthError.Failure refusal) {
                    boolean checkedAtConsent = OAuthScopes.ORGANIZATIONS_READ.equals(view.scope())
                            || OAuthScopes.INVESTIGATIONS_RUN.equals(view.scope());
                    if (!checkedAtConsent || refusal.error() != OAuthError.ACCESS_DENIED) throw refusal;
                    // Close the interaction before appending its terminal refusal.
                    store.deny(db, handle);
                    auditInteraction(db, handle, AuditTrail.ProtocolEvent.OAUTH_AUTHORIZATION_DENIED, correlation);
                    return null;
                }
                auditInteraction(db, handle, AuditTrail.ProtocolEvent.OAUTH_AUTHORIZATION_GRANTED, correlation);
                return issued;
            });
            cookie(res, "", 0);
            if (code == null) {
                redirect(res, view.redirectUri() + "?error=access_denied&state=" + enc(view.state()));
                return;
            }
            redirect(res, view.redirectUri() + "?code=" + code.value() + "&state=" + enc(view.state()));
        } else throw new BadRequest();
    }

    private static void auditInteraction(java.sql.Connection db, OAuthStore.Interaction handle,
                                         AuditTrail.ProtocolEvent event, UUID correlation) throws java.sql.SQLException {
        try (var q = db.prepareStatement("SELECT tt.oauth_audit_interaction(?,?,?)")) {
            q.setObject(1, handle.id());
            q.setString(2, event.name());
            q.setObject(3, correlation);
            q.execute();
        }
    }

    private void tokenCors(HttpServletRequest req, HttpServletResponse res) {
        res.addHeader("Vary", "Origin");
        String origin = OAuthCors.singleHeader(req, "Origin");
        if (clients.acceptsOrigin(origin)) {
            res.setHeader("Access-Control-Allow-Origin", origin);
        }
    }

    private void token(HttpServletRequest req, HttpServletResponse res) throws Exception {
        if (req.getHeader("Authorization") != null) {
            res.setHeader("WWW-Authenticate", "Basic realm=\"TupleTrace\"");
            error(res, 401, "invalid_client");
            return;
        }
        var correlation = RequestCorrelation.current(req);
        OAuthTransactions.Token result;
        try {
            result = transactions.exchange(store, body(req), correlation);
        } catch (OAuthError.Failure refusal) {
            transactions.run(db -> {
                AuditTrail.write(db, null, null, AuditTrail.ProtocolEvent.OAUTH_EXCHANGE_REFUSED, null, correlation);
                return null;
            });
            throw refusal;
        }
        if (result == null) { error(res, 400, "invalid_grant"); return; }
        var json = Json.createObjectBuilder().add("access_token", result.value()).add("token_type", "Bearer")
                .add("expires_in", result.seconds());
        if (result.scope() != null) json.add("scope", result.scope());
        res.setContentType("application/json");
        res.getWriter().print(json.build());
    }

    static String csrf(OAuthStore.Interaction handle, String phase) throws Exception {
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(handle.binding().value().getBytes(UTF_8), "HmacSHA256"));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
                mac.doFinal(("form:" + handle.id() + ":" + phase).getBytes(UTF_8)));
    }

    static OAuthStore.Interaction handle(Cookie[] cookies) {
        String value = null;
        if (cookies != null) for (Cookie cookie : cookies) {
            if (!COOKIE.equals(cookie.getName())) continue;
            if (value != null) throw new BadRequest();
            value = cookie.getValue();
        }
        if (value == null || value.length() != 80 || value.charAt(36) != '.') throw new BadRequest();
        UUID id = UUID.fromString(value.substring(0,36));
        if (!value.startsWith(id.toString())) throw new BadRequest();
        return new OAuthStore.Interaction(id, OAuthSecret.parse(value.substring(37)));
    }

    private static void cookie(HttpServletResponse res, String value, int age) {
        // Only a server-generated UUID and base64url binding, or the empty deletion value.
        res.addHeader("Set-Cookie", COOKIE + "=" + value + "; Path=/; Max-Age=" + age
                + "; Secure; HttpOnly; SameSite=Lax");
    }

    private static Map<String,List<String>> body(HttpServletRequest req) throws IOException {
        String type = req.getContentType();
        if (req.getQueryString() != null || type == null ||
                !type.split(";",2)[0].strip().equalsIgnoreCase("application/x-www-form-urlencoded")) throw new BadRequest();
        byte[] bytes = req.getInputStream().readNBytes(16385);
        try {
            if (bytes.length > 16384) throw new BadRequest();
            for (byte b : bytes) if (b < 0) throw new BadRequest();
            return parse(new String(bytes, StandardCharsets.US_ASCII));
        } finally { Arrays.fill(bytes, (byte) 0); }
    }

    static Map<String,List<String>> parse(String raw) {
        if (raw == null || raw.length() > 16384) throw new BadRequest();
        var result = new HashMap<String,List<String>>();
        for (var pair : raw.split("&", -1)) {
            int equals = pair.indexOf('=');
            String name = decode(equals < 0 ? pair : pair.substring(0, equals));
            String value = equals < 0 ? "" : decode(pair.substring(equals + 1));
            result.computeIfAbsent(name, ignored -> new ArrayList<>()).add(value);
        }
        return result;
    }

    private static String decode(String value) {
        byte[] bytes = new byte[value.length()];
        int n = 0;
        try {
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if (c < 32 || c > 126) throw new BadRequest();
                if (c == '%') {
                    if (i + 2 >= value.length()) throw new BadRequest();
                    bytes[n++] = (byte) HexFormat.fromHexDigits(value, i+1, i+3);
                    i += 2;
                } else bytes[n++] = (byte) (c == '+' ? ' ' : c);
            }
            return UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes, 0, n)).toString();
        } catch (CharacterCodingException malformed) {
            throw new BadRequest();
        } finally { Arrays.fill(bytes, (byte) 0); }
    }

    private static String one(Map<String,List<String>> values, String name) {
        var entries = values.get(name);
        if (entries == null || entries.size() != 1) throw new BadRequest();
        return entries.getFirst();
    }

    private static String enc(String value) { return URLEncoder.encode(value, UTF_8); }

    private static void form(HttpServletRequest req, HttpServletResponse res, OAuthStore.View view,
                             String csrf, int status, String message) throws IOException {
        res.setStatus(status);
        res.setContentType("text/html;charset=UTF-8");
        // Browsers also check form-action on a redirect after a form submission.
        res.setHeader("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; " +
                "form-action 'self' https://" + URI.create(view.redirectUri()).getRawAuthority());
        String controls = view.phase().equals("PENDING") ?
                "<label>Courriel <input type=email name=email autocomplete=username required></label> " +
                "<label>Mot de passe <input type=password name=password autocomplete=current-password required></label> " +
                "<label>Code MFA <input name=otp autocomplete=one-time-code></label> " +
                "<button name=action value=login>Se connecter</button>" :
                "<button name=action value=allow>Autoriser</button>";
        // client_id uses the registry's unreserved ASCII alphabet; scope and messages are closed sets.
        res.getWriter().print("<!doctype html><html lang=fr><meta charset=utf-8><title>TupleTrace</title>" +
                "<main><h1>Autorisation TupleTrace</h1><p>Application : " + view.clientId() +
                "</p><p>Accès demandé : " + (view.scope() == null ? "aucun" :
                        ("datasets:read".equals(view.scope()) ? "Lire les jeux de données de votre organisation." : "") +
                        ("iam:admin".equals(view.scope()) ? "Administrer les comptes ordinaires de votre organisation." : "") +
                        ("iam:recovery".equals(view.scope()) ? "Renouveler vos codes de secours." : "") +
                        ("datasets:protect".equals(view.scope()) ? "Protéger un jeu de données de votre organisation." : "") +
                        ("datasets:import".equals(view.scope()) ? "Importer un jeu de données dans votre organisation." : "") +
                        ("audit:read".equals(view.scope()) ? "Consulter le journal de votre organisation." : "") +
                        (OAuthScopes.ORGANIZATIONS_READ.equals(view.scope()) ? "Consulter votre organisation." : "") +
                        (OAuthScopes.INVESTIGATIONS_RUN.equals(view.scope()) ? "Analyser un extrait suspect." : "") +
                        ("recipients:manage".equals(view.scope()) ? "Consulter et inscrire les destinataires de votre organisation." : "") +
                        ("distributions:prepare".equals(view.scope()) ? "Préparer une distribution dans votre organisation." : "") +
                        ("distributions:validate".equals(view.scope()) ? "Valider une distribution préparée par une autre personne." : "") +
                        ("copies:download".equals(view.scope()) ? "Télécharger votre copie avec un lien temporaire valide." : "") +
                        (OAuthScopes.profile(view.scope()) ? "Lire votre profil. " : "") +
                        (OAuthScopes.revokeFactor(view.scope()) ? "Révoquer votre facteur MFA." : "")) + "</p><p>" +
                message + "</p><form method=post action=\"" + req.getContextPath() + INTERACTION + "\">" +
                "<input type=hidden name=csrf value=\"" + csrf + "\">" + controls +
                " <button name=action value=deny formnovalidate>Refuser</button></form></main></html>");
    }

    private static void redirect(HttpServletResponse res, String location) {
        res.setStatus(303);
        res.setHeader("Location", location);
    }

    private static void error(HttpServletResponse res, int status, String code) throws IOException {
        res.setStatus(status);
        res.setContentType("application/json");
        res.getWriter().print(Json.createObjectBuilder().add("error", code).build());
    }
    private static final class BadRequest extends RuntimeException {}
}
