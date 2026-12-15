import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.google.gson.stream.MalformedJsonException;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Observe Gson's lenient tree parser independently of the Firebase rejection policy. */
public final class OwnGson {
    private static final Pattern COLON = Pattern.compile(
        "^Expected ':' at line ([0-9]+) column ([0-9]+) path (.*)$", Pattern.MULTILINE);

    private static JsonObject parse(String input) {
        JsonObject result = new JsonObject();
        try {
            JsonElement value = JsonParser.parseString(input);
            result.add("value", value);
            try { value.getAsJsonObject(); } catch (IllegalStateException nonobject) {
                result.addProperty("error", "nonobject");
                result.addProperty("message", nonobject.getMessage());
            }
        } catch (JsonSyntaxException error) {
            Throwable cause = error.getCause();
            result.addProperty("error", "malformed");
            result.addProperty("message", error.getMessage());
            if (cause instanceof MalformedJsonException) {
                Matcher match = COLON.matcher(cause.getMessage());
                if (match.find()) {
                    result.addProperty("error", "colon");
                    result.addProperty("line", Integer.parseInt(match.group(1)));
                    result.addProperty("column", Integer.parseInt(match.group(2)));
                    result.addProperty("path", match.group(3));
                }
            }
        }
        return result;
    }

    public static void main(String[] args) throws Exception {
        BufferedReader lines = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        Gson gson = new com.google.gson.GsonBuilder().serializeNulls().create();
        for (String line; (line = lines.readLine()) != null;) {
            String input = new String(HexFormat.of().parseHex(line), StandardCharsets.UTF_8);
            System.out.println(gson.toJson(parse(input)));
        }
    }
}
