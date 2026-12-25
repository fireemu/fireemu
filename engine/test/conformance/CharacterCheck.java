import java.io.BufferedReader;
import java.io.InputStreamReader;

class CharacterCheck {
    public static void main(String[] args) throws Exception {
        if (Runtime.version().feature() != 21) throw new IllegalStateException("Requires JDK 21");
        Process driver = new ProcessBuilder("build/conformance/character_driver").inheritIO()
            .redirectOutput(ProcessBuilder.Redirect.PIPE).start();
        int differences = 0;
        try (var input = new BufferedReader(new InputStreamReader(driver.getInputStream()))) {
            for (int c = 0; c <= Character.MAX_VALUE; c++) {
                String expected = (Character.isAlphabetic(c) ? 1 : 0) + " " +
                    Character.toLowerCase(c) + " " + Character.toUpperCase(c);
                if (!expected.equals(input.readLine())) differences++;
            }
            if (input.readLine() != null) throw new IllegalStateException("Unexpected character rows");
        } finally {
            if (driver.waitFor() != 0) throw new IllegalStateException("Character driver failed");
        }
        System.out.println("RTDB Character: 65536 cases, " + differences + " differences");
        if (differences != 0) System.exit(1);
    }
}
