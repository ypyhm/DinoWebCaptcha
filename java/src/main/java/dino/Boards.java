package dino;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;

final class Boards {
    static Long integer(JsonElement value) {
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) return null;
        try { return Long.valueOf(value.getAsString()); }
        catch (NumberFormatException error) { return null; }
    }

    private static boolean close(JsonElement value, double expected, double tolerance) {
        return value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isNumber() &&
                Math.abs(value.getAsDouble() - expected) <= tolerance;
    }

    static boolean matches(String mode, String stored, JsonElement answer) {
        if (mode.equals("slider") || mode.equals("slider-v2")) {
            return close(answer, Double.parseDouble(stored), 1.25);
        }
        var expected = Server.JSON.fromJson(stored, JsonArray.class);
        if (answer == null || !answer.isJsonArray() || answer.getAsJsonArray().size() != expected.size()) return false;
        var values = answer.getAsJsonArray();
        if (mode.equals("curve")) {
            return expected.size() == 2 && close(values.get(0), expected.get(0).getAsDouble(), 2) &&
                    close(values.get(1), expected.get(1).getAsDouble(), 2);
        }
        for (int i = 0; i < expected.size(); i++) {
            var item = values.get(i);
            if (!item.isJsonObject()) return false;
            Long x = integer(item.getAsJsonObject().get("x")), y = integer(item.getAsJsonObject().get("y"));
            if (x == null || y == null || x < 0 || x >= 300 || y < 0 || y >= 150) return false;
            var target = expected.get(i).getAsJsonObject();
            long dx = x - target.get("x").getAsLong(), dy = y - target.get("y").getAsLong();
            if (dx * dx + dy * dy > 625) return false;
        }
        return true;
    }
}
