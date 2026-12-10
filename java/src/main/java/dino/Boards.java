package dino;

import com.google.gson.*;
import com.google.gson.reflect.TypeToken;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.*;
import java.util.function.IntBinaryOperator;
import java.util.function.BiPredicate;
import javax.imageio.ImageIO;

final class Boards {
    private static final int WIDTH = 300, HEIGHT = 150, INK = 0x1b3355;
    private final SecureRandom rng = new SecureRandom();
    private final Map<String, List<String>> glyphs;
    private final List<List<String>> masks;
    private final Map<String, List<String>> iconTiles;
    private final Map<String, String> iconNames;
    record Board(Map<String, Object> data, Object answer) {}

    Boards(Path root) throws IOException {
        glyphs = Server.JSON.fromJson(Files.readString(root.resolve("shared/glyphs.json")),
                new TypeToken<Map<String, List<String>>>() {}.getType());
        Map<String,List<String>> shapes = Server.JSON.fromJson(Files.readString(root.resolve("shared/slider-masks.json")),
                new TypeToken<Map<String,List<String>>>() {}.getType());
        masks = List.copyOf(shapes.values());
        iconTiles = shapes;
        iconNames = Server.JSON.fromJson(Files.readString(root.resolve("shared/icon-names.json")),
                new TypeToken<Map<String, String>>() {}.getType());
    }

    private static String png(int w, int h, IntBinaryOperator rgb, boolean alpha) throws IOException {
        var image = new BufferedImage(w, h, alpha ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) image.setRGB(x, y, rgb.applyAsInt(x, y));
        }
        var out = new ByteArrayOutputStream();
        if (!ImageIO.write(image, "png", out)) throw new IOException("PNG image writer unavailable");
        return Base64.getEncoder().encodeToString(out.toByteArray());
    }

    Board make(String mode, byte[] background, int scatter) throws IOException {
        if (mode.equals("click")) return new Board(Map.of(), true);
        int a = rng.nextInt(100), b = rng.nextInt(100);
        IntBinaryOperator original = (x, y) -> {
            if (background != null && background.length == WIDTH * HEIGHT * 3) {
                int i = (y * WIDTH + x) * 3;
                return (((Byte.toUnsignedInt(background[i]) * 3 + 247) / 4) << 16) |
                        (((Byte.toUnsignedInt(background[i + 1]) * 3 + 247) / 4) << 8) |
                        ((Byte.toUnsignedInt(background[i + 2]) * 3 + 247) / 4);
            }
            int shade = (int)Math.round(17 * Math.sin((x + a) / 23.0) + 16 * Math.cos((y + b) / 16.0));
            return ((143 + shade) << 16) | ((185 + shade) << 8) | (205 + (int)Math.round(shade / 2.0));
        };
        IntBinaryOperator texture = (x, y) -> {
            if (scatter == 0) return original.applyAsInt(x, y);
            int spread = scatter * 2 + 1;
            int sx = Math.clamp(x + (x * 37 + y * 61 + a) % spread - scatter, 0, WIDTH - 1);
            int sy = Math.clamp(y + (x * 61 + y * 13 + b) % spread - scatter, 0, HEIGHT - 1);
            return original.applyAsInt(sx, sy);
        };
        if (mode.equals("slider") || mode.equals("slider-v2")) {
            int x = rng.nextInt(58, 256), size = 32;
            int bend = mode.equals("slider-v2") ? rng.nextInt(32, 58) : 0;
            int y = bend == 0 ? rng.nextInt(30, 98) : rng.nextInt(79, 102);
            double t = (double)x / (WIDTH - size), half = size / 2.0;
            double top = y - bend * 4 * t * (1 - t);
            double angle = Math.atan(-bend * 4 * (1 - 2 * t) / (WIDTH - size));
            double cos = Math.cos(angle), sin = Math.sin(angle);
            List<String> mask = masks.get(rng.nextInt(masks.size()));
            BiPredicate<Double, Double> inside = (u,v) -> u >= 0 && u < size && v >= 0 && v < size &&
                    mask.get((int)(v * 48 / size)).charAt((int)(u * 48 / size)) == '1';
            String image = png(WIDTH, HEIGHT, (px, py) -> {
                double dx = px + .5 - x - half, dy = py + .5 - top - half;
                return Math.abs(dx) < size && Math.abs(dy) < size &&
                        inside.test(cos * dx + sin * dy + half, -sin * dx + cos * dy + half)
                        ? INK : texture.applyAsInt(px, py);
            }, false);
            String piece = png(size, size, (px, py) -> {
                if (!inside.test(px + .5, py + .5)) return 0;
                double dx = px + .5 - half, dy = py + .5 - half;
                return 0xff000000 | original.applyAsInt((int)Math.floor(x + half + cos * dx - sin * dy),
                        (int)Math.floor(top + half + sin * dx + cos * dy));
            }, true);
            Map<String,Object> data = new HashMap<>(Map.of("image", image, "piece", piece, "y", y, "size", size));
            if (bend != 0) data.put("bend", bend);
            return new Board(data, x);
        }
        if (mode.equals("curve")) {
            int bend = (rng.nextBoolean() ? -1 : 1) * rng.nextInt(19, 55);
            String image = png(WIDTH, HEIGHT, (x, y) -> {
                double u = (x - 20) / 260.0;
                return u >= 0 && u <= 1 && Math.abs(y - 75 - bend * 4 * u * (1 - u)) < 2 ? INK : texture.applyAsInt(x, y);
            }, false);
            return new Board(Map.of("image", image), bend);
        }
        boolean icon = mode.equals("icon");
        var letters = new ArrayList<>(icon ? iconNames.keySet() : glyphs.keySet());
        Collections.shuffle(letters, rng);
        var pool = new ArrayList<>(List.of(0, 1, 2, 3, 4, 5, 6, 7));
        Collections.shuffle(pool, rng);
        var targets = List.copyOf(pool.subList(0, 3));
        String image = png(WIDTH, HEIGHT, (x, y) -> {
            String label = letters.get(y / 75 * 4 + x / 75);
            if (icon) {
                int dx = x % 75 - 13, dy = y % 75 - 13;
                return dx >= 0 && dx < 48 && dy >= 0 && dy < 48 && iconTiles.get(label).get(dy).charAt(dx) == '1'
                        ? INK : texture.applyAsInt(x, y);
            }
            int gx = x % 75 - 20, gy = y % 75 - 20;
            var glyph = glyphs.get(label);
            return gx >= 0 && gx < 35 && gy >= 0 && gy < 35 && glyph.get(gy / 5).charAt(gx / 5) == '1'
                    ? INK : texture.applyAsInt(x, y);
        }, false);
        return new Board(Map.of("image", image, "prompt", targets.stream().map(i -> icon ? iconNames.get(letters.get(i)) : letters.get(i)).toList()), targets);
    }

    static Long integer(JsonElement value) {
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) return null;
        try { return Long.valueOf(value.getAsString()); }
        catch (NumberFormatException error) { return null; }
    }

    static boolean matches(String mode, String stored, JsonElement answer) {
        if (mode.equals("click")) return new JsonPrimitive(true).equals(answer);
        if (mode.equals("slider") || mode.equals("slider-v2") || mode.equals("curve")) {
            if (answer == null || !answer.isJsonPrimitive() || !answer.getAsJsonPrimitive().isNumber()) return false;
            double actual = answer.getAsDouble(), expected = Double.parseDouble(stored);
            return Double.isFinite(actual) && Math.abs(actual - expected) <= 2.5;
        }
        var expected = Server.JSON.fromJson(stored, JsonArray.class);
        if (answer == null || !answer.isJsonArray() || answer.getAsJsonArray().size() != expected.size()) return false;
        for (int i = 0; i < expected.size(); i++) {
            var item = answer.getAsJsonArray().get(i);
            if (!item.isJsonObject()) return false;
            Long x = integer(item.getAsJsonObject().get("x")), y = integer(item.getAsJsonObject().get("y"));
            if (x == null || y == null || x < 0 || x >= WIDTH || y < 0 || y >= HEIGHT) return false;
            var target = expected.get(i);
            if (mode.equals("text") && target.isJsonObject()) {
                Long tx = integer(target.getAsJsonObject().get("x")), ty = integer(target.getAsJsonObject().get("y"));
                if (tx == null || ty == null) return false;
                long dx = x - tx, dy = y - ty;
                if (dx * dx + dy * dy > 25 * 25) return false;
            } else {
                Long cell = integer(target);
                if (cell == null || y / 75 * 4 + x / 75 != cell) return false;
            }
        }
        return true;
    }
}
