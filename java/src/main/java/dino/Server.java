package dino;

import com.google.gson.*;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.security.KeyFactory;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.KeyAgreement;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class Server {
    static final Gson JSON = new GsonBuilder().setStrictness(Strictness.STRICT).create();
    private static final Pattern ID = Pattern.compile("[a-f0-9]{64}");
    private static final Pattern GEN = Pattern.compile("[a-f0-9]{16}");
    private static final Pattern CHUNK = Pattern.compile("/widget-chunks/([a-f0-9]{16})/bundle");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();
    private static final Set<String> STAGES = Set.of("/api/init", "/api/puzzle", "/api/verify", "/api/token");
    private final Path root = Path.of(env("DINO_ROOT", ".")).toAbsolutePath().normalize();
    private final Path database = Path.of(env("DINO_DB", root.resolve("var/java.sqlite").toString())).toAbsolutePath();
    private final String secret = env("DINO_SECRET", "");
    private final Protocol protocol;
    private final Boards boards;

    private record Protocol(int version, List<String> modes, List<String> environment_probes) {}
    private record Envelope(String stage, String id, byte[] key, String requestIv, JsonObject data) {}
    private record Result(int status, Map<String, ?> body) {}
    private record Risk(String ip, int maximum, int retiredWeight) {}
    private static final class ApiError extends Exception {
        final int status;
        final long retry;
        ApiError(int status, String message) { this(status, message, 0); }
        ApiError(int status, String message, long retry) {
            super(message);
            this.status = status;
            this.retry = retry;
        }
    }

    private Server() throws Exception {
        if (utf8(secret).length < 32) throw new IllegalArgumentException("DINO_SECRET must contain at least 32 bytes");
        protocol = JSON.fromJson(Files.readString(root.resolve("shared/protocol.json")), Protocol.class);
        boards = new Boards(root);
        Files.createDirectories(database.getParent());
        Class.forName("org.sqlite.JDBC");
        String schema = Files.readString(root.resolve("shared/schema.sql"));
        try (var connection = connect(); var statement = connection.createStatement()) {
            statement.execute("PRAGMA journal_mode=WAL");
            for (String query : schema.split(";")) {
                if (!query.isBlank()) statement.execute(query);
            }
        }
    }

    private static String env(String name, String fallback) {
        String value = System.getenv(name);
        return value == null || value.isEmpty() ? fallback : value;
    }

    private Connection connect() throws SQLException {
        var props = new Properties();
        props.setProperty("busy_timeout", "5000");
        return DriverManager.getConnection("jdbc:sqlite:" + database, props);
    }

    private static PreparedStatement prepare(Connection db, String sql, Object... args) throws SQLException {
        var statement = db.prepareStatement(sql);
        try {
            for (int i = 0; i < args.length; i++) statement.setObject(i + 1, args[i]);
            return statement;
        } catch (SQLException error) {
            statement.close();
            throw error;
        }
    }

    private static int exec(Connection db, String sql, Object... args) throws SQLException {
        try (var statement = prepare(db, sql, args)) {
            return statement.executeUpdate();
        }
    }

    private static byte[] utf8(String str) { return str.getBytes(StandardCharsets.UTF_8); }
    private static byte[] random(int size) {
        byte[] value = new byte[size];
        RANDOM.nextBytes(value);
        return value;
    }

    private static byte[] hash(byte[] value, byte[] suffix) {
        try {
            var md = MessageDigest.getInstance("SHA-256");
            md.update(value);
            return md.digest(suffix);
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
    }

    private static byte[] hash(String value) { return hash(utf8(value), new byte[0]); }
    private static String digest(String value) { return HEX.formatHex(hash(value)); }
    private static String text(JsonObject body, String name) {
        var v = body.get(name);
        return v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isString() ? v.getAsString() : "";
    }

    private static byte[] decode(String value) {
        if (value.length() > 4096) throw new IllegalArgumentException("Oversized input");
        byte[] raw = Base64.getDecoder().decode(value);
        if (!b64(raw).equals(value)) throw new IllegalArgumentException("Invalid Base64");
        return raw;
    }
    private static String b64(byte[] raw) { return Base64.getEncoder().encodeToString(raw); }

    private static byte[] crypt(int op, byte[] key, byte[] iv, byte[] data, String aad) throws GeneralSecurityException {
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(op, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        cipher.updateAAD(utf8(aad));
        return cipher.doFinal(data);
    }
    private static byte[] parity(byte[] data, boolean inverse) {
        byte[] result = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            int j = i / 2 + i % 2 * ((data.length + 1) / 2);
            if (inverse) result[i] = data[j];
            else result[j] = data[i];
        }
        return result;
    }

    private static byte[] layer(int op, byte[] key, String id, int index, String context, byte[] iv, byte[] data)
            throws GeneralSecurityException {
        int profile = 0;
        if (!id.isEmpty()) {
            int first = Integer.parseInt(id.substring(0, 2), 16) & 7;
            int other = Integer.parseInt(id.substring(2, 4), 16) % 7;
            profile = index == 0 ? first : other + (other >= first ? 1 : 0);
            int config = Integer.parseInt(id.substring(4 + 2 * index, 6 + 2 * index), 16) % 6;
            context += "|" + index + "|" + profile + "|" + config;
            String configHash = switch (config % 3) {
                case 0 -> "HmacSHA256";
                case 1 -> "HmacSHA384";
                default -> "HmacSHA512";
            };
            Mac derived = Mac.getInstance(configHash);
            derived.init(new SecretKeySpec(key, configHash));
            key = derived.doFinal(utf8("suite|" + profile + "|" + context));
            if (config >= 3) {
                derived.init(new SecretKeySpec(key, configHash));
                key = derived.doFinal(utf8("expand|" + context));
            }
            String digest = (profile & 2) == 0 ? "HmacSHA256" : "HmacSHA512";
            Mac hmac = Mac.getInstance(digest);
            hmac.init(new SecretKeySpec(key, digest));
            key = Arrays.copyOf(hmac.doFinal(utf8(context)), (profile & 1) == 0 ? 16 : 32);
        }
        if (iv.length != 12 || (op == Cipher.DECRYPT_MODE && data.length <= 16)) throw new IllegalArgumentException();
        if ((profile & 4) != 0 && op == Cipher.DECRYPT_MODE) data = parity(data, true);
        byte[] result = crypt(op, key, iv, data, context);
        return (profile & 4) != 0 && op == Cipher.ENCRYPT_MODE ? parity(result, false) : result;
    }

    private static String aad(String stage, String direction, String id, String nonce) {
        return String.join("|", "dino-v6", stage, direction, id, nonce);
    }

    private static JsonElement parse(byte[] body) throws IOException {
        String input = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(body)).toString();
        return JSON.fromJson(input, JsonElement.class);
    }

    private static byte[] bootstrapKey(String privatePem, String client) throws GeneralSecurityException {
        var factory = KeyFactory.getInstance("EC");
        var peer = factory.generatePublic(new X509EncodedKeySpec(decode(client)));
        if (!(peer instanceof ECPublicKey ec) || ec.getParams().getCurve().getField().getFieldSize() != 256)
            throw new IllegalArgumentException();
        var der = Base64.getMimeDecoder().decode(privatePem.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", ""));
        var agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(factory.generatePrivate(new PKCS8EncodedKeySpec(der)));
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    private Envelope protect(Connection db, String stage, JsonObject data, long now, String authorization) throws Exception {
        String id = text(data, "id");
        byte[] key;
        if (stage.equals("init")) {
            id = text(data, "generation");
            if (!GEN.matcher(id).matches()) throw new ApiError(409, "generation_expired");
            try (var query = prepare(db, "SELECT private_key FROM js_transport_keys_v6 WHERE generation=?", id);
                 var row = query.executeQuery()) {
                if (!row.next()) throw new ApiError(409, "generation_expired");
                key = bootstrapKey(row.getString(1), text(data, "client"));
            } catch (GeneralSecurityException | IllegalArgumentException error) {
                throw new ApiError(400, "invalid_envelope");
            }
        } else if (stage.equals("token")) {
            id = "";
            if (!MessageDigest.isEqual(hash("Bearer " + secret), hash(Objects.toString(authorization, "")))) {
                throw new ApiError(401, "unauthorized");
            }
            key = hash("dino-token-v1|" + secret);
        } else {
            if (!ID.matcher(id).matches()) throw new ApiError(400, "invalid_id");
            try (var query = prepare(db, "SELECT key FROM challenges WHERE id=? AND expires>?", id, now);
                 var row = query.executeQuery()) {
                if (!row.next()) throw new ApiError(409, "challenge_unavailable");
                key = row.getBytes(1);
            }
        }
        String iv = text(data, "iv");
        try {
            byte[] nonce = decode(iv), encrypted = decode(text(data, "data"));
            if (nonce.length != 12 || encrypted.length <= 16) throw new IllegalArgumentException();
            String context = aad(stage, "request", id, "");
            byte[] plain = layer(Cipher.DECRYPT_MODE, key, id, 1, context, nonce, encrypted);
            if (!id.isEmpty()) {
                if (plain.length < 12) throw new IllegalArgumentException();
                plain = layer(Cipher.DECRYPT_MODE, key, id, 0, context,
                        Arrays.copyOf(plain, 12), Arrays.copyOfRange(plain, 12, plain.length));
            }
            var clear = parse(plain);
            if (clear == null || !clear.isJsonObject()) throw new IllegalArgumentException();
            if (stage.equals("init")) clear.getAsJsonObject().addProperty("generation", id);
            return new Envelope(stage, id, key, iv, clear.getAsJsonObject());
        } catch (GeneralSecurityException | IllegalArgumentException | JsonParseException | IOException error) {
            throw new ApiError(400, "invalid_envelope");
        }
    }

    private Map<String, ?> seal(Envelope request, Map<String, ?> body) throws GeneralSecurityException {
        byte[] iv = random(12);
        String context = aad(request.stage, "response", request.id, request.requestIv);
        byte[] plain = utf8(JSON.toJson(body));
        if (!request.id.isEmpty()) {
            byte[] inner = random(12);
            byte[] sealed = layer(Cipher.ENCRYPT_MODE, request.key, request.id, 0, context, inner, plain);
            plain = Arrays.copyOf(inner, inner.length + sealed.length);
            System.arraycopy(sealed, 0, plain, inner.length, sealed.length);
        }
        byte[] cipher = layer(Cipher.ENCRYPT_MODE, request.key, request.id, 1, context, iv, plain);
        return Map.of("v", protocol.version, "iv", b64(iv), "data", b64(cipher));
    }

    private void limit(Connection db, String source, long now, int max, int weight) throws SQLException, ApiError {
        if (weight == 0) return;
        long minute = now / 60, expiry = (minute + 1) * 60;
        String bucket = digest(secret + "|" + source + "|" + minute);
        try (var query = prepare(db, "INSERT INTO limits VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET hits=hits+excluded.hits RETURNING hits", bucket, expiry, weight);
             var row = query.executeQuery()) {
            if (!row.next()) throw new SQLException("Missing rate-limit counter");
            if (row.getLong(1) > max) throw new ApiError(429, "rate_limited", expiry - now);
        }
    }

    private Map<String, ?> initialize(Connection db, JsonObject input, long now, Risk risk) throws Exception {
        String mode = text(input, "mode"), generation = text(input, "generation");
        if (!protocol.modes.contains(mode)) throw new ApiError(400, "invalid_mode");
        if (!GEN.matcher(generation).matches()) throw new ApiError(409, "generation_expired");
        boolean retired;
        try (var query = prepare(db, "SELECT retired FROM js_generations WHERE id=? AND coalesce(retired,created+(SELECT lifetime FROM runtime_policy))>?", generation, now);
             var row = query.executeQuery()) {
            if (!row.next()) throw new ApiError(409, "generation_expired");
            retired = row.getObject(1) != null;
        }
        if (retired) limit(db, "ip|" + risk.ip, now, risk.maximum, risk.retiredWeight);
        String id = generation + HEX.formatHex(random(24));
        byte[] key = random(32);
        exec(db, "INSERT INTO challenges(id,mode,key,expires) VALUES(?,?,?,?)", id, mode, key, now + 180);
        return Map.of("id", id, "key", b64(key), "probes", protocol.environment_probes);
    }

    private record ChallengeGate(String mark, String salt, int difficulty, String source, String device) {}

    private static void recordReputation(Connection db, String source, String device, int amount, long now) throws SQLException {
        exec(db, "INSERT INTO reputation(subject,score,expires) VALUES(?1,max(0,?3),?4+1200),(?2,max(0,?3),?4+1200) ON CONFLICT(subject) DO UPDATE SET score=max(0,min(16,CASE WHEN reputation.expires>?4 THEN reputation.score+?3 ELSE ?3 END)),expires=CASE WHEN ?3>0 THEN excluded.expires ELSE reputation.expires END",
                source, device, amount, now);
    }

    private static ChallengeGate readGate(Connection db, String id, long now) throws SQLException {
        try (var query = prepare(db, "SELECT mark,salt,difficulty,source,device FROM hashwx_gates WHERE id=? AND expires>?", id, now);
             var row = query.executeQuery()) {
            return row.next() ? new ChallengeGate(row.getString(1), row.getString(2), row.getInt(3), row.getString(4), row.getString(5)) : null;
        }
    }

    private static ChallengeGate requireGate(Connection db, Envelope envelope, long now) throws SQLException, ApiError {
        var gate = readGate(db, envelope.id, now);
        if (gate == null) throw new ApiError(409, "challenge_unavailable");
        String mark = text(envelope.data, "mark");
        if (!mark.matches("[0-9a-f]{32}") || !MessageDigest.isEqual(utf8(mark), utf8(gate.mark))) {
            recordReputation(db, gate.source, gate.device, 2, now);
            throw new ApiError(400, "invalid_handshake");
        }
        return gate;
    }

    private Map<String, ?> puzzle(Connection db, Envelope envelope, long now, Risk risk) throws Exception {
        String mode;
        try (var query = prepare(db, "SELECT mode FROM challenges WHERE id=? AND expires>? AND answer IS NULL", envelope.id, now);
             var row = query.executeQuery()) {
            if (!row.next()) throw new ApiError(409, "challenge_unavailable");
            mode = row.getString(1);
        }
        int fpLimit, scatter;
        try (var query = db.prepareStatement("SELECT fp_limit,scatter FROM runtime_policy"); var row = query.executeQuery()) {
            if (!row.next()) throw new SQLException("Missing runtime settings");
            fpLimit = row.getInt(1);
            scatter = row.getInt(2);
        }
        if (text(envelope.data, "phase").equals("honey")) return handshake(db, envelope, now, risk.ip, fpLimit);
        var gate = requireGate(db, envelope, now);
        String nonce = text(envelope.data, "nonce");
        if (!verifyWork(gate, nonce)) {
            recordReputation(db, gate.source, gate.device, 3, now);
            throw new ApiError(400, "invalid_proof");
        }
        byte[] background = null;
        if (!mode.equals("click")) {
            try (var query = db.prepareStatement("SELECT rgb FROM backgrounds ORDER BY random() LIMIT 1"); var row = query.executeQuery()) {
                if (row.next()) background = row.getBytes(1);
            }
        }
        if (!protocol.modes.contains(mode)) throw new ApiError(409, "challenge_unavailable");
        var board = boards.make(mode, background, scatter);
        if (exec(db, "UPDATE challenges SET answer=? WHERE id=? AND expires>? AND answer IS NULL",
                JSON.toJson(board.answer()), envelope.id, now) != 1) throw new ApiError(409, "challenge_unavailable");
        var result = new HashMap<>(board.data());
        result.put("mode", mode);
        return result;
    }

    private boolean verifyWork(ChallengeGate gate, String nonce) throws ApiError, InterruptedException {
        if (!nonce.matches("0|[1-9][0-9]{0,9}") || Long.parseLong(nonce) > 0xffffffffL) return false;
        Process verifier;
        try {
            verifier = new ProcessBuilder(env("DINO_NODE", "node"), root.resolve("web/hashwx.cjs").toString(),
                    gate.salt, nonce, Integer.toString(10000 << (gate.difficulty - 10)))
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        } catch (IOException error) {
            throw new ApiError(503, "unavailable");
        }
        try {
            if (!verifier.waitFor(5, TimeUnit.SECONDS)) throw new ApiError(503, "unavailable");
            return switch (verifier.exitValue()) {
                case 0 -> true;
                case 1 -> false;
                default -> throw new ApiError(503, "unavailable");
            };
        } finally {
            if (verifier.isAlive()) verifier.destroyForcibly();
        }
    }

    private Map<String, ?> handshake(Connection db, Envelope envelope, long now, String ip, int fpLimit) throws Exception {
        var items = envelope.data.get("items");
        if (items == null || !items.isJsonObject() || items.getAsJsonObject().size() != protocol.environment_probes.size() + 1) {
            throw new ApiError(400, "invalid_client_data");
        }
        var names = new ArrayList<>(protocol.environment_probes);
        names.add("fingerprint");
        var signals = new JsonObject();
        try {
            for (String name : names) {
                String value = text(items.getAsJsonObject(), name);
                if (value.length() > 128) throw new IllegalArgumentException();
                byte[] packet = decode(value);
                if (packet.length <= 28) throw new IllegalArgumentException();
                String context = "dino-v6|environment|" + envelope.id + "|" + name;
                byte[] clear = layer(Cipher.DECRYPT_MODE, envelope.key, envelope.id, 0, context,
                        Arrays.copyOfRange(packet, 0, 12), Arrays.copyOfRange(packet, 12, packet.length));
                var decoded = JsonParser.parseString(new String(clear, StandardCharsets.UTF_8));
                if (!decoded.isJsonPrimitive() || (name.equals("fingerprint")
                        ? !decoded.getAsJsonPrimitive().isString() || !ID.matcher(decoded.getAsString()).matches()
                        : !decoded.getAsJsonPrimitive().isBoolean())) throw new IllegalArgumentException();
                signals.add(name, decoded);
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new ApiError(400, "invalid_client_data");
        }
        String fp = signals.get("fingerprint").getAsString();
        int weight = 1 + (signals.get("webdriver").getAsBoolean() ? 3 : 0)
                + (!signals.get("storage").getAsBoolean() && !signals.get("worker").getAsBoolean() ? 1 : 0)
                + (!signals.get("canvas").getAsBoolean() && !signals.get("webgl").getAsBoolean() ? 1 : 0);
        if (readGate(db, envelope.id, now) != null) throw new ApiError(409, "challenge_unavailable");
        limit(db, "fp|" + fp, now, fpLimit, weight);
        String source = digest(secret + "|reputation|source|" + ip);
        String device = digest(secret + "|reputation|device|" + fp);
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(envelope.key, "HmacSHA256"));
        String expected = HEX.formatHex(mac.doFinal(utf8("dino-honey|" + envelope.id)));
        String proof = text(envelope.data, "proof");
        var trap = envelope.data.get("website");
        if (trap == null || !trap.isJsonPrimitive() || !trap.getAsJsonPrimitive().isString() || !trap.getAsString().isEmpty() ||
                !ID.matcher(proof).matches() || !MessageDigest.isEqual(utf8(proof), utf8(expected))) {
            recordReputation(db, source, device, 3, now);
            throw new ApiError(400, "invalid_handshake");
        }
        int total;
        try (var query = prepare(db, "SELECT coalesce(sum(score),0) FROM reputation WHERE subject IN (?,?) AND expires>?",
                source, device, now); var row = query.executeQuery()) {
            total = row.next() ? row.getInt(1) : 0;
        }
        int difficulty = Math.min(14, 10 + total / 4 + (weight >= 4 ? 1 : 0));
        String mark = HEX.formatHex(random(16)), salt = HEX.formatHex(random(32));
        if (exec(db, "INSERT INTO hashwx_gates SELECT ?,?,?,?,?,?,expires FROM challenges WHERE id=? AND expires>? AND answer IS NULL ON CONFLICT(id) DO NOTHING",
                envelope.id, mark, salt, difficulty, source, device, envelope.id, now) != 1) {
            throw new ApiError(409, "challenge_unavailable");
        }
        return Map.of("mark", mark, "salt", salt, "work", 10000 << (difficulty - 10));
    }

    private Map<String, ?> verify(Connection db, Envelope envelope, long now) throws Exception {
        var gate = requireGate(db, envelope, now);
        String mode, expected;
        try (var query = prepare(db, "DELETE FROM challenges WHERE id=? AND expires>? AND answer IS NOT NULL RETURNING mode,answer", envelope.id, now);
             var row = query.executeQuery()) {
            if (!row.next()) throw new ApiError(409, "challenge_unavailable");
            mode = row.getString(1);
            expected = row.getString(2);
        }
        if (!protocol.modes.contains(mode) || !Boards.matches(mode, expected, envelope.data.get("answer"))) {
            recordReputation(db, gate.source, gate.device, 1, now);
            throw new ApiError(400, "incorrect_answer");
        }
        String token = HEX.formatHex(random(32));
        db.setAutoCommit(false);
        try {
            exec(db, "INSERT INTO tokens VALUES(?,?)", digest(token), now + 120);
            exec(db, "UPDATE js_generations SET successes=successes+1 WHERE id=?", envelope.id.substring(0, 16));
            recordReputation(db, gate.source, gate.device, -2, now);
            db.commit();
        } catch (SQLException error) {
            db.rollback();
            throw error;
        }
        return Map.of("token", token);
    }

    private Map<String, ?> redeem(Connection db, Envelope envelope, long now) throws Exception {
        String token = text(envelope.data, "token");
        if (!ID.matcher(token).matches() || exec(db, "DELETE FROM tokens WHERE hash=? AND expires>?", digest(token), now) != 1) {
            throw new ApiError(400, "invalid_token");
        }
        return Map.of("valid", true);
    }

    private static String ip(HttpExchange exchange) {
        String peer = exchange.getRemoteAddress().getAddress().getHostAddress();
        String forwarded = exchange.getRequestHeaders().getFirst("X-Real-IP");
        if (peer.equals(env("DINO_TRUSTED_PROXY", "")) && forwarded != null) {
            try {
                if (forwarded.matches("[0-9.]+") && forwarded.chars().filter(c -> c == '.').count() == 3 ||
                        forwarded.contains(":") && forwarded.matches("[0-9a-fA-F:.]+"))
                    return java.net.InetAddress.getByName(forwarded).getHostAddress();
            } catch (IOException ignored) { }
        }
        return peer;
    }

    private Risk risk(Connection db, HttpExchange exchange, long now, boolean enqueue) throws SQLException {
        String address = ip(exchange);
        String peer = exchange.getRemoteAddress().getAddress().getHostAddress();
        String country = peer.equals(env("DINO_TRUSTED_PROXY", "")) ?
                exchange.getRequestHeaders().getFirst("X-Dino-Country") : null;
        if (country != null && (country.equals("XX") || !country.matches("[A-Z]{2}"))) country = null;
        int maximum, outside, weight;
        boolean ipnet;
        try (var query = db.prepareStatement("SELECT ip_limit,outside_limit,retired_weight,ipnet FROM runtime_policy");
             var row = query.executeQuery()) {
            if (!row.next()) throw new SQLException("Missing runtime settings");
            maximum = row.getInt(1);
            outside = row.getInt(2);
            weight = row.getInt(3);
            ipnet = row.getInt(4) != 0;
        }
        if (country == null && ipnet) {
            String hash = digest(secret + "|geo|" + address);
            boolean cached;
            try (var query = prepare(db, "SELECT country FROM ip_regions WHERE hash=? AND expires>?", hash, now);
                 var row = query.executeQuery()) {
                cached = row.next();
                if (cached) country = row.getString(1);
            }
            if (!cached && enqueue) exec(db, """
                    INSERT INTO ip_regions(hash,pending_ip,expires) SELECT ?,?,?
                    WHERE (SELECT count(*) FROM ip_regions WHERE pending_ip IS NOT NULL AND expires>?)<100
                    ON CONFLICT(hash) DO UPDATE SET pending_ip=excluded.pending_ip,country=NULL,expires=excluded.expires
                    WHERE ip_regions.expires<=?
                    """, hash, address, now + 300, now, now);
        }
        return new Risk(address, country != null && !country.equals("CN") ? outside : maximum, weight);
    }

    private Result api(HttpExchange exchange, String stage) throws Exception {
        if (!exchange.getRequestMethod().equals("POST")) {
            exchange.getResponseHeaders().set("Allow", "POST");
            throw new ApiError(405, "method_not_allowed");
        }
        byte[] bytes = exchange.getRequestBody().readNBytes(16385);
        if (bytes.length > 16384) throw new ApiError(413, "body_too_large");
        JsonElement element;
        try { element = parse(bytes); }
        catch (JsonParseException | IOException error) { throw new ApiError(400, "invalid_json"); }
        if (element == null || !element.isJsonObject() ||
                !Objects.equals(Boards.integer(element.getAsJsonObject().get("v")), (long)protocol.version)) {
            throw new ApiError(400, "invalid_request");
        }
        var body = element.getAsJsonObject();
        long now = Instant.now().getEpochSecond();
        try (var db = connect()) {
            Risk risk = null;
            if (!stage.equals("token")) {
                risk = risk(db, exchange, now, stage.equals("init"));
                limit(db, "ip|" + risk.ip, now, risk.maximum, 1);
                int stageLimit = stage.equals("init") ? (risk.maximum + 1) / 2 : 24;
                limit(db, stage + "|" + risk.ip, now, Math.min(risk.maximum, stageLimit), 1);
            }
            for (String table : List.of("challenges", "tokens", "limits", "hashwx_gates", "reputation")) exec(db, "DELETE FROM " + table + " WHERE expires<=?", now);
            var request = protect(db, stage, body, now, exchange.getRequestHeaders().getFirst("Authorization"));
            try {
                if (stage.equals("puzzle") || stage.equals("verify")) {
                    int weight = 1;
                    try (var query = prepare(db, "SELECT source FROM hashwx_gates WHERE id=? AND mark=? AND expires>?",
                            request.id, text(request.data, "mark"), now); var row = query.executeQuery()) {
                        if (row.next() && !row.getString(1).equals(digest(secret + "|reputation|source|" + risk.ip))) weight = 3;
                    }
                    limit(db, "session|" + request.id, now, 12, weight);
                }
                Map<String, ?> result = switch (stage) {
                    case "init" -> initialize(db, request.data, now, risk);
                    case "puzzle" -> puzzle(db, request, now, risk);
                    case "verify" -> verify(db, request, now);
                    default -> redeem(db, request, now);
                };
                return new Result(200, seal(request, result));
            } catch (ApiError error) {
                if (error.retry > 0) exchange.getResponseHeaders().set("Retry-After", Long.toString(error.retry));
                return new Result(error.status, seal(request, Map.of("error", error.getMessage())));
            }
        }
    }

    private byte[] widget() throws Exception {
        try (var db = connect(); var query = db.prepareStatement("SELECT widget FROM current_widget_v6"); var row = query.executeQuery()) {
            if (row.next()) return utf8(row.getString(1));
        }
        var process = new ProcessBuilder(env("DINO_NODE", "node"), root.resolve("web/generations.cjs").toString(), database.toString())
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        var output = CompletableFuture.supplyAsync(() -> {
            try (var stream = process.getInputStream()) { return stream.readNBytes(350000); }
            catch (IOException error) { throw new java.io.UncheckedIOException(error); }
        });
        try {
            byte[] data = output.get(45, TimeUnit.SECONDS);
            if (!process.waitFor(5, TimeUnit.SECONDS) || process.exitValue() != 0 || data.length == 0 || data.length >= 350000)
                throw new IOException("Widget generation unavailable");
            return data;
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            String path = exchange.getRequestURI().getRawPath();
            Result result;
            try {
                if ((path.equals("/load.js")) && exchange.getRequestMethod().equals("GET")) {
                    send(exchange, 200, "text/javascript", widget());
                    return;
                }
                if (path.equals("/hashwx.wasm") && exchange.getRequestMethod().equals("GET")) {
                    send(exchange, 200, "application/wasm", Files.readAllBytes(root.resolve("vendor/hashwx/hashwx.wasm")));
                    return;
                }
                var chunk = CHUNK.matcher(path);
                if (chunk.matches() && exchange.getRequestMethod().equals("GET")) {
                    String salt = Objects.toString(exchange.getRequestHeaders().getFirst("X-Dino-Salt"), "");
                    String nonce = Objects.toString(exchange.getRequestHeaders().getFirst("X-Dino-Nonce"), "");
                    var helper = new ProcessBuilder(env("DINO_NODE","node"), root.resolve("web/delivery.cjs").toString(),
                            database.toString(), chunk.group(1), salt, nonce).redirectError(ProcessBuilder.Redirect.INHERIT).start();
                    try {
                        var output = CompletableFuture.supplyAsync(() -> {
                            try (var stream = helper.getInputStream()) { return stream.readNBytes(400000); }
                            catch (IOException error) { throw new java.io.UncheckedIOException(error); }
                        });
                        byte[] wire = output.get(8, TimeUnit.SECONDS);
                        if (!helper.waitFor(1, TimeUnit.SECONDS) || helper.exitValue() != 0) throw new IOException();
                        var delivery = JSON.fromJson(new String(wire, StandardCharsets.UTF_8), JsonObject.class);
                        send(exchange, delivery.get("status").getAsInt(), "application/json", utf8(JSON.toJson(delivery.get("body"))));
                        return;
                    } finally {
                        if (helper.isAlive()) helper.destroyForcibly();
                    }
                }
                if (!STAGES.contains(path)) throw new ApiError(404, "not_found");
                result = api(exchange, path.substring(5));
            } catch (ApiError error) {
                if (error.retry > 0) exchange.getResponseHeaders().set("Retry-After", Long.toString(error.retry));
                result = new Result(error.status, Map.of("error", error.getMessage()));
            } catch (Exception error) {
                System.err.println(error.getClass().getSimpleName());
                result = new Result(503, Map.of("error", "unavailable"));
            }
            send(exchange, result.status, "application/json", utf8(JSON.toJson(result.body)));
        }
    }

    private static void send(HttpExchange exchange, int status, String type, byte[] body) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
        exchange.sendResponseHeaders(status, body.length);
        exchange.getResponseBody().write(body);
    }

    public static void main(String... args) throws Exception {
        var app = new Server();
        var address = new InetSocketAddress(env("HOST", "127.0.0.1"), Integer.parseInt(env("PORT", "8083")));
        var http = HttpServer.create(address, 64);
        http.createContext("/", app::handle);
        http.setExecutor(Executors.newFixedThreadPool(Math.max(4, Math.min(16, Runtime.getRuntime().availableProcessors()))));
        http.start();
    }
}
