import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/** Observe Gson's lenient tree parser independently of the Firebase rejection policy. */
public final class OwnGson {
    private static JsonObject parse(String input) {
        JsonObject result = new JsonObject();
        try {
            result.add("value", JsonParser.parseString(input).getAsJsonObject());
        } catch (JsonSyntaxException | IllegalStateException error) {
            result.addProperty("message", error.getMessage());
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
