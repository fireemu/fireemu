import java.util.SplittableRandom;
/**
 * JDK（19以降）の Double.toString をビット列つきで書き出す。fireemu の java_double との照合用。
 *
 *   java tools/rtdb-java-double/JavaDoubles.java > /tmp/java-doubles.tsv
 *   JAVA_DOUBLES=/tmp/java-doubles.tsv cargo test --release -p fireemu-adapter-database --test json_text -- --ignored java_double_matches_the_jdk
 */
public class JavaDoubles {
  public static void main(String[] a) {
    StringBuilder sb = new StringBuilder();
    SplittableRandom r = new SplittableRandom(7);
    for (long k = 1; k <= 20000; k++) { double d = Double.longBitsToDouble(k); sb.append(Long.toHexString(k)).append('\t').append(Double.toString(d)).append('\n'); }
    for (int e = 0; e < 2047; e++) for (int j = -3; j <= 3; j++) { long b = ((long) e << 52) + j; if (b <= 0) continue; double d = Double.longBitsToDouble(b); if (Double.isNaN(d)||Double.isInfinite(d)) continue; sb.append(Long.toHexString(b)).append('\t').append(Double.toString(d)).append('\n'); }
    int n = 0;
    while (n < 3000000) { long b = r.nextLong(); double d = Double.longBitsToDouble(b); if (Double.isNaN(d)||Double.isInfinite(d)) continue; sb.append(Long.toHexString(b)).append('\t').append(Double.toString(d)).append('\n'); n++; }
    // 1桁で読み戻せるすべてのdouble（各桁×各指数）。
    for (int e = -325; e <= 308; e++) for (int dg = 1; dg <= 9; dg++) { double d = Double.parseDouble(dg + "e" + e); if (d == 0.0 || Double.isInfinite(d)) continue; sb.append(Long.toHexString(Double.doubleToLongBits(d))).append('\t').append(Double.toString(d)).append('\n'); }
    // 1e15帯の0.125刻み（最短の候補2つが同じだけ近い値が多い）
    for (long m = 1; m < 200000; m++) { double d = 1e15 + m * 0.125; long b = Double.doubleToLongBits(d); sb.append(Long.toHexString(b)).append('\t').append(Double.toString(d)).append('\n'); }
    System.out.print(sb);
  }
}
