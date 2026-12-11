package dino;

import com.google.gson.*;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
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
import java.util.concurrent.Executors;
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
    private final String behaviorRisk, behaviorRecord, behaviorBurst, behaviorClaim, behaviorLearn, behaviorMotionLearn;
    private final Path database = Path.of(env("DINO_DB", root.resolve("var/java.sqlite").toString())).toAbsolutePath();
    private final String secret = env("DINO_SECRET", "");
    private final Protocol protocol;

    private record Protocol(int version, List<String> modes, List<String> environment_probes, List<String> fingerprint_fields) {}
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
        Files.createDirectories(database.getParent());
        Class.forName("org.sqlite.JDBC");
        behaviorRisk = Files.readString(root.resolve("shared/behavior-risk.sql"));
        behaviorBurst = Files.readString(root.resolve("shared/behavior-burst.sql"));
        behaviorClaim = Files.readString(root.resolve("shared/behavior-claim.sql"));
        behaviorLearn = Files.readString(root.resolve("shared/behavior-learn.sql"));
        behaviorMotionLearn = Files.readString(root.resolve("shared/behavior-motion-learn.sql"));
        behaviorRecord = Files.readString(root.resolve("shared/behavior-record.sql"));
        String schema = Files.readString(root.resolve("shared/schema.sql"));
        try (var connection = connect(); var statement = connection.createStatement()) {
            statement.execute("PRAGMA journal_mode=WAL");
            // SQLite trigger bodies use semicolons inside one statement.
            String[] parts = schema.split("CREATE TRIGGER ", 2);
            for (String query : parts[0].split(";")) {
                if (!query.isBlank()) statement.execute(query);
            }
            if (parts.length == 2) statement.execute("CREATE TRIGGER " + parts[1]);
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
        return String.join("|", "dino-v9", stage, direction, id, nonce);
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
        String credential = "";
        byte[] key;
        if (stage.equals("init")) {
            id = text(data, "generation");
            if (!GEN.matcher(id).matches()) throw new ApiError(409, "generation_expired");
            try (var query = prepare(db, "SELECT private_key FROM js_transport_keys_v8 WHERE generation=?", id);
                 var row = query.executeQuery()) {
                if (!row.next()) throw new ApiError(409, "generation_expired");
                key = bootstrapKey(row.getString(1), text(data, "client"));
            } catch (GeneralSecurityException | IllegalArgumentException error) {
                throw new ApiError(400, "invalid_envelope");
            }
        } else if (stage.equals("token")) {
            id = "";
            String auth = Objects.toString(authorization, "");
            if (!auth.matches("Bearer dino_app_[a-f0-9]{64}")) throw new ApiError(401, "unauthorized");
            credential = digest(auth);
            try (var query = prepare(db, "SELECT 1 FROM captcha_app_credentials WHERE auth_hash=?", credential);
                 var row = query.executeQuery()) {
                if (!row.next()) throw new ApiError(401, "unauthorized");
            }
            key = hash("dino-token-v1|" + auth.substring(7));
        } else {
            if (!ID.matcher(id).matches()) throw new ApiError(400, "invalid_id");
            try (var query = prepare(db, "SELECT key FROM challenges WHERE id=? AND expires>? AND substr(id,1,16) IN (SELECT generation FROM widget_protocol_v9)", id, now);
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
            if (stage.equals("token")) clear.getAsJsonObject().addProperty("authenticatedApp", credential);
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

    private Map<String, ?> initialize(Connection db, Envelope envelope, long now, Risk risk) throws Exception {
        var input = envelope.data;
        var selected = new JsonObject();
        for (String field : List.of("mode","site_key","purpose","origin","allowed_modes","flow","flow_exp","flow_proof")) {
            if (input.has(field)) selected.add(field,input.get(field));
        }
        var got = requestPow("site",Map.of("context",JSON.toJson(selected),"source",digest(secret + "|reputation|source|" + risk.ip)));
        var scope = JSON.fromJson(new String(got.body(), StandardCharsets.UTF_8),JsonObject.class);
        if (got.statusCode() != 200) throw new ApiError(got.statusCode(),text(scope,"error"));
        String mode = text(scope,"mode"), generation = text(input,"generation");
        if (!GEN.matcher(generation).matches()) throw new ApiError(409, "generation_expired");
        boolean retired;
        try (var query = prepare(db, "SELECT retired FROM js_generations WHERE id=? AND id IN (SELECT generation FROM widget_protocol_v9) AND coalesce(retired,created+(SELECT lifetime FROM runtime_policy))>?", generation, now);
             var row = query.executeQuery()) {
            if (!row.next()) throw new ApiError(409, "generation_expired");
            retired = row.getObject(1) != null;
        }
        if (retired) limit(db, "ip|" + risk.ip, now, risk.maximum, risk.retiredWeight);
        String id = generation + HEX.formatHex(random(24));
        byte[] key = random(32);
        exec(db, "INSERT INTO challenges(id,mode,key,expires) VALUES(?,?,?,?)", id, mode, key, now + 180);
        try {
            int limit;
            try (var query = prepare(db,"SELECT fp_limit FROM runtime_policy"); var row = query.executeQuery()) {
                row.next();
                limit = row.getInt(1);
            }
            exec(db,"INSERT INTO challenge_scope_v9 VALUES(?,?,?,?,?,?,?)",id,text(scope,"site_key"),
                    text(scope,"purpose"),text(scope,"origin"),text(scope,"audience"),text(scope,"flow"),now+180);
            var gate = issueGate(db, envelope, id, now, risk.ip, limit,scope.get("pressure").getAsInt());
            Map<String,Object> response = new LinkedHashMap<>(gate);
            response.put("mode",mode);
            response.put("id",id);
            response.put("key",b64(key));
            return response;
        } catch (Exception error) {
            exec(db,"DELETE FROM challenges WHERE id=?",id);
            exec(db,"DELETE FROM challenge_scope_v9 WHERE id=?",id);
            throw error;
        }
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
            throw new ApiError(400, "invalid_session_proof");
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
        var gate = requireGate(db, envelope, now);
        String nonce = text(envelope.data, "nonce");
        if (!verifyWork(gate, nonce)) {
            recordReputation(db, gate.source, gate.device, 3, now);
            throw new ApiError(400, "invalid_proof");
        }
        if (!protocol.modes.contains(mode)) throw new ApiError(409, "challenge_unavailable");
        var ratio = envelope.data.get("pixel_ratio");
        var prepared = requestPow("board",Map.of("mode",mode,"challenge",envelope.id,"scale",ratio != null && ratio.toString().equals("2") ? "2" : "1"));
        if (prepared.statusCode() != 200) throw new ApiError(503,"unavailable");
        var board = JSON.fromJson(new String(prepared.body(),StandardCharsets.UTF_8),JsonObject.class);
        if (exec(db, "UPDATE challenges SET answer=? WHERE id=? AND expires>? AND answer IS NULL",
                JSON.toJson(board.get("answer")), envelope.id, now) != 1) throw new ApiError(409, "challenge_unavailable");
        var result = new LinkedHashMap<String,Object>();
        for (var entry : board.getAsJsonObject("board").entrySet()) result.put(entry.getKey(),entry.getValue());
        result.put("mode", mode);
        return result;
    }

    private boolean verifyWork(ChallengeGate gate, String nonce) throws ApiError, InterruptedException {
        if (!nonce.matches("0|[1-9][0-9]{0,9}") || Long.parseLong(nonce) > 0xffffffffL) return false;
        try {
            var response = requestPow("verify", Map.of("salt",gate.salt,"nonce",nonce,"work",Integer.toString(10000 << (gate.difficulty - 10))));
            if (response.statusCode() != 200) throw new IOException("PoW verifier unavailable");
            var result = JSON.fromJson(new String(response.body(), StandardCharsets.UTF_8), JsonObject.class);
            return result.get("valid").getAsBoolean();
        } catch (IOException | RuntimeException error) {
            throw new ApiError(503,"unavailable");
        }
    }

    private static final HttpClient POW_HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();

    private static HttpResponse<byte[]> requestPow(String route, Map<String,String> values) throws IOException, InterruptedException {
        var query = new StringJoiner("&");
        values.forEach((key,value) -> query.add(key + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8)));
        var uri = URI.create("http://127.0.0.1:" + env("DINO_POW_PORT","8787") + "/" + route + "?" + query);
        return POW_HTTP.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(route.equals("loader") ? 50 : 5)).GET().build(),HttpResponse.BodyHandlers.ofByteArray());
    }

    private static String fingerprintWire(JsonElement value) {
        if (value.isJsonNull()) return "n";
        if (value.isJsonArray()) {
            var values = new java.util.StringJoiner(",", "[", "]");
            for (var item : value.getAsJsonArray()) values.add(fingerprintWire(item));
            return values.toString();
        }
        var item = value.getAsJsonPrimitive();
        if (item.isString()) return "s" + b64(utf8(item.getAsString()));
        if (item.isBoolean()) return item.getAsBoolean() ? "t" : "f";
        return String.format(java.util.Locale.ROOT, "d%016x", Double.doubleToLongBits(item.getAsDouble() + 0.0));
    }

    private static boolean validFingerprintPart(JsonElement value) {
        if (value.isJsonNull()) return true;
        if (value.isJsonPrimitive()) {
            return !value.getAsJsonPrimitive().isNumber() || Double.isFinite(value.getAsDouble());
        }
        if (!value.isJsonArray() || value.getAsJsonArray().size() > 8) return false;
        for (var item : value.getAsJsonArray()) {
            if (item.isJsonArray() || !validFingerprintPart(item)) return false;
        }
        return true;
    }

    private Map<String, ?> issueGate(Connection db, Envelope envelope, String id, long now, String ip, int fpLimit, int pressure) throws Exception {
        var items = envelope.data.get("items");
        if (items == null || !items.isJsonObject() || items.getAsJsonObject().size() != protocol.environment_probes.size() + protocol.fingerprint_fields.size()) {
            throw new ApiError(400, "invalid_client_data");
        }
        var names = new ArrayList<>(protocol.environment_probes);
        names.addAll(protocol.fingerprint_fields);
        var signals = new JsonObject();
        try {
            for (String name : names) {
                String value = text(items.getAsJsonObject(), name);
                if (value.length() > 512) throw new IllegalArgumentException();
                byte[] packet = decode(value);
                if (packet.length <= 28) throw new IllegalArgumentException();
                String context = "dino-v9|environment|" + envelope.id + "|" + name;
                byte[] clear = layer(Cipher.DECRYPT_MODE, envelope.key, envelope.id, 0, context,
                        Arrays.copyOfRange(packet, 0, 12), Arrays.copyOfRange(packet, 12, packet.length));
                var decoded = JsonParser.parseString(new String(clear, StandardCharsets.UTF_8));
                boolean valid = protocol.environment_probes.contains(name)
                        ? decoded.isJsonPrimitive() && decoded.getAsJsonPrimitive().isBoolean()
                        : validFingerprintPart(decoded);
                if (!valid) throw new IllegalArgumentException();
                signals.add(name, decoded);
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new ApiError(400, "invalid_client_data");
        }
        if (signals.get("webdriver").getAsBoolean() || !signals.get("canvas").getAsBoolean()) {
            throw new ApiError(403, "browser_environment_rejected");
        }
        var parts = new JsonArray();
        for (String field : protocol.fingerprint_fields) parts.add(signals.get(field));
        String fp = digest(fingerprintWire(parts));
        if (!signals.get("wasm").getAsBoolean()) {
            try (var query = prepare(db, "SELECT sha256_compat FROM pow_compatibility WHERE id=1"); var row = query.executeQuery()) {
                if (!row.next() || row.getInt(1) == 0) throw new ApiError(403, "browser_update_required");
            }
        }
        int weight = !signals.get("storage").getAsBoolean() && !signals.get("worker").getAsBoolean() ? 2 : 1;
        if (readGate(db, id, now) != null) throw new ApiError(409, "challenge_unavailable");
        limit(db, "fp|" + fp, now, fpLimit, weight);
        String source = digest(secret + "|reputation|source|" + ip);
        String device = digest(secret + "|reputation|device|" + fp);
        int total;
        try (var query = prepare(db, "SELECT coalesce(sum(score),0) FROM reputation WHERE subject IN (?,?) AND expires>?",
                source, device, now); var row = query.executeQuery()) {
            total = row.next() ? row.getInt(1) : 0;
        }
        int difficulty = Math.min(14, 10 + total / 4 + pressure);
        boolean wasm = signals.get("wasm").getAsBoolean();
        if (!wasm) difficulty = Math.max(12, difficulty);
        String mark = HEX.formatHex(random(16)), salt = (wasm ? "" : "s") + HEX.formatHex(random(32));
        if (exec(db, "INSERT INTO hashwx_gates SELECT ?,?,?,?,?,?,expires FROM challenges WHERE id=? AND expires>? AND answer IS NULL ON CONFLICT(id) DO NOTHING",
                id, mark, salt, difficulty, source, device, id, now) != 1) {
            throw new ApiError(409, "challenge_unavailable");
        }
        return Map.of("mark", mark, "salt", salt, "work", 10000 << (difficulty - 10));
    }

    private boolean weighBehavior(Connection db, Envelope envelope, String mode, long now, String ip, ChallengeGate gate) throws SQLException {
        var signals = envelope.data.get("behavior");
        int assessed, score, penalty, retry, fast, train;
        String motionSample;
        try (var query = prepare(db, behaviorRisk, envelope.id, JSON.toJson(signals),
                digest(secret + "|reputation|source|" + ip), now, mode); var row = query.executeQuery()) {
            if (!row.next()) return false;
            assessed = row.getInt(1);
            score = row.getInt(2);
            penalty = row.getInt(3);
            retry = row.getInt(4);
            fast = row.getInt(5);
            train = row.getInt(6);
            motionSample = row.getString(7);
        }
        if (fast > 0) exec(db, behaviorBurst, gate.device, (now / 20 + 1) * 20);
        if (assessed > 0) exec(db, behaviorRecord, now / 86400, score > 0 ? 1 : 0, retry);
        if (penalty > 0) recordReputation(db, gate.source, gate.device, penalty, now);
        if (train > 0) {
            var sample = signals.getAsJsonObject();
            String input = text(sample, "input");
            if (exec(db, behaviorClaim, envelope.id, mode, input, now) > 0) {
                exec(db, behaviorLearn, envelope.id, mode, input, sample.get("elapsed").getAsInt(), sample.get("first_ms").getAsInt(), now);
                if (!motionSample.equals("{}")) exec(db, behaviorMotionLearn, envelope.id, mode, motionSample, now);
            }
        }
        return retry == 1;
    }

    private Map<String, ?> verify(Connection db, Envelope envelope, long now, String ip) throws Exception {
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
        boolean retry;
        db.setAutoCommit(false);
        try {
            retry = weighBehavior(db, envelope, mode, now, ip, gate);
            if (!retry) {
                if (exec(db,"INSERT INTO scoped_tokens_v9 SELECT ?,site_key,purpose,origin,audience,?,flow,? FROM challenge_scope_v9 WHERE id=? AND expires>? AND EXISTS (SELECT 1 FROM challenge_timing WHERE challenge_timing.id=challenge_scope_v9.id AND CAST((julianday()-2440587.5)*86400000 AS INTEGER)-shown_ms>=180)",digest(token),mode,now+120,envelope.id,now)!=1) throw new ApiError(409,"challenge_unavailable");
                exec(db, "UPDATE js_generations SET successes=successes+1 WHERE id=?", envelope.id.substring(0, 16));
            }
            db.commit();
        } catch (SQLException error) {
            db.rollback();
            throw error;
        }
        if (retry) throw new ApiError(403, "behavior_retry");
        return Map.of("token", token);
    }

    private Map<String, ?> redeem(Connection db, Envelope envelope, long now) throws Exception {
        String token = text(envelope.data, "token");
        if (!ID.matcher(token).matches()) throw new ApiError(400,"invalid_token");
        var names = List.of("mode","origin","audience","purpose","site_key","flow");
        var args = new ArrayList<Object>(List.of(digest(token),now));
        for (String name : names) {
            String value = text(envelope.data,name);
            if (envelope.data.has(name) && value.isEmpty()) throw new ApiError(400,"invalid_claims");
            args.add(value);
        }
        args.add(text(envelope.data,"authenticatedApp"));
        try (var query = prepare(db,"DELETE FROM scoped_tokens_v9 WHERE hash=? AND expires>? AND mode=coalesce(nullif(?,''),mode) AND origin=coalesce(nullif(?,''),origin) AND audience=coalesce(nullif(?,''),audience) AND purpose=coalesce(nullif(?,''),purpose) AND site_key=coalesce(nullif(?,''),site_key) AND flow=? AND (SELECT auth_hash FROM captcha_app_credentials WHERE site_key=scoped_tokens_v9.site_key)=? RETURNING mode,origin,audience,purpose,site_key,flow",args.toArray());
             var row = query.executeQuery()) {
            if (!row.next()) throw new ApiError(400,"invalid_token");
            Map<String,Object> result = new LinkedHashMap<>();
            result.put("valid",true);
            for (String name : names) result.put(name,row.getString(name));
            return result;
        }
    }

    private static String canonicalIp(String value) {
        if (value == null) return "";
        if (!value.contains(":")) {
            if (!value.matches("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")) return "";
            return java.util.Arrays.stream(value.split("\\.")).mapToInt(Integer::parseInt).allMatch(part -> part <= 255)
                    ? value : "";
        }
        if (!value.matches("[0-9a-fA-F:.]+")) return "";
        try {
            var address = java.net.InetAddress.getByName(value);
            byte[] bytes = address.getAddress();
            if (bytes.length == 4) return address.getHostAddress();
            var hex = java.util.HexFormat.of().formatHex(bytes);
            var parts = new java.util.StringJoiner(":");
            for (int i = 0; i < hex.length(); i += 4) parts.add(hex.substring(i, i + 4));
            return parts.toString();
        } catch (IOException ignored) { return ""; }
    }

    private static String ip(HttpExchange exchange) {
        String peer = canonicalIp(exchange.getRemoteAddress().getAddress().getHostAddress());
        String forwarded = exchange.getRequestHeaders().getFirst("X-Real-IP");
        if (!peer.isEmpty() && peer.equals(canonicalIp(env("DINO_TRUSTED_PROXY", ""))) && forwarded != null) {
            String address = canonicalIp(forwarded);
            if (!address.isEmpty()) return address;
        }
        return peer;
    }

    private Risk risk(Connection db, HttpExchange exchange, long now, boolean enqueue) throws SQLException {
        String address = ip(exchange);
        String peer = canonicalIp(exchange.getRemoteAddress().getAddress().getHostAddress());
        String country = !peer.isEmpty() && peer.equals(canonicalIp(env("DINO_TRUSTED_PROXY", ""))) ?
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
            for (String table : List.of("challenges", "tokens", "limits","hashwx_gates","reputation","challenge_scope_v9","scoped_tokens_v9","challenge_timing","behavior_bursts","behavior_training_claims")) exec(db, "DELETE FROM " + table + " WHERE expires<=?", now);
            exec(db, "DELETE FROM behavior_motion_models WHERE expires<=coalesce((SELECT frozen_at FROM behavior_model_settings WHERE id=1),?)", now);
            var request = protect(db, stage, body, now, exchange.getRequestHeaders().getFirst("Authorization"));
            try {
                if (!stage.equals("token")) {
                    exec(db,"DELETE FROM request_load WHERE second<=?",now-6);
                    exec(db,"INSERT INTO request_load VALUES(?,1) ON CONFLICT(second) DO UPDATE SET requests=requests+1",now);
                }
                if (stage.equals("init")) {
                    String origin=exchange.getRequestHeaders().getFirst("Origin");
                    if (origin==null) origin="http://"+exchange.getRequestHeaders().getFirst("Host");
                    request.data.addProperty("origin",origin);
                }
                if (stage.equals("puzzle") || stage.equals("verify")) {
                    int weight = 1;
                    try (var query = prepare(db, "SELECT source FROM hashwx_gates WHERE id=? AND mark=? AND expires>?",
                            request.id, text(request.data, "mark"), now); var row = query.executeQuery()) {
                        if (row.next() && !row.getString(1).equals(digest(secret + "|reputation|source|" + risk.ip))) weight = 3;
                    }
                    limit(db, "session|" + request.id, now, 12, weight);
                }
                Map<String, ?> result = switch (stage) {
                    case "init" -> initialize(db, request, now, risk);
                    case "puzzle" -> puzzle(db, request, now, risk);
                    case "verify" -> verify(db, request, now, risk.ip);
                    default -> redeem(db, request, now);
                };
                return new Result(200, seal(request, result));
            } catch (ApiError error) {
                if (error.retry > 0) exchange.getResponseHeaders().set("Retry-After", Long.toString(error.retry));
                return new Result(error.status, seal(request, Map.of("error", error.getMessage())));
            }
        }
    }

    private static final Map<String, String> DEMO_TYPES = Map.of(
            "/", "text/html", "/demo.html", "text/html", "/demo.css", "text/css",
            "/demo.js", "application/javascript", "/LICENSE", "text/plain");

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            String path = exchange.getRequestURI().getRawPath();
            Result result;
            try {
                if (DEMO_TYPES.containsKey(path) && exchange.getRequestMethod().equals("GET")) {
                    var page = requestPow("public-demo", Map.of("page", path));
                    String type = page.statusCode() == 200 ? DEMO_TYPES.get(path) : "text/plain";
                    send(exchange, page.statusCode(), type, page.body());
                    return;
                }
                if ((path.equals("/load.js")) && exchange.getRequestMethod().equals("GET")) {
                    var loader = requestPow("loader",Map.of("ip", ip(exchange)));
                    send(exchange, loader.statusCode(), loader.statusCode() == 200 ? "text/javascript" : "application/json", loader.body());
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
                    var delivery = requestPow("bundle", Map.of("generation",chunk.group(1),"salt",salt,"nonce",nonce,"ip",ip(exchange),
                            "algorithm",Objects.toString(exchange.getRequestHeaders().getFirst("X-Dino-Pow"),""),
                            "format",Objects.toString(exchange.getRequestHeaders().getFirst("X-Dino-Format"),"")));
                    send(exchange, delivery.statusCode(), "application/json", delivery.body());
                    return;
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
