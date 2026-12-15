import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Utilidades: hexadecimal, SHA-256 y aritmética modular (usada por Hill). */
public final class Util {

    private static final char[] DIGITOS = "0123456789ABCDEF".toCharArray();

    private Util() { }

    /** Bytes → texto hexadecimal en mayúsculas, sin separadores. */
    public static String aHex(byte[] datos) {
        if (datos == null) return "";
        char[] salida = new char[datos.length * 2];
        for (int i = 0; i < datos.length; i++) {
            int v = datos[i] & 0xFF;
            salida[2 * i] = DIGITOS[v >>> 4];
            salida[2 * i + 1] = DIGITOS[v & 0x0F];
        }
        return new String(salida);
    }

    /** Hexadecimal agrupado de 2 en 2 dígitos ("FF 00 1A ..."). */
    public static String aHexAgrupado(byte[] datos) {
        return aHex(datos).replaceAll("(..)(?!$)", "$1 ");
    }

    /** Texto hexadecimal → bytes (ignora espacios, ':' y '-'). */
    public static byte[] desdeHex(String texto) {
        if (texto == null) throw new IllegalArgumentException("Texto hexadecimal vacío");
        String limpio = texto.replaceAll("[\\s:\\-]", "");
        if (limpio.startsWith("0x") || limpio.startsWith("0X")) limpio = limpio.substring(2);
        if (limpio.isEmpty()) throw new IllegalArgumentException("Texto hexadecimal vacío");
        if (limpio.length() % 2 != 0)
            throw new IllegalArgumentException("El texto hexadecimal debe tener un número par de dígitos");
        byte[] salida = new byte[limpio.length() / 2];
        for (int i = 0; i < salida.length; i++) {
            int alto = Character.digit(limpio.charAt(2 * i), 16);
            int bajo = Character.digit(limpio.charAt(2 * i + 1), 16);
            if (alto < 0 || bajo < 0)
                throw new IllegalArgumentException("Carácter no hexadecimal en la posición " + (2 * i));
            salida[i] = (byte) ((alto << 4) | bajo);
        }
        return salida;
    }

    /** SHA-256: si cambia un solo bit de la entrada, el resumen cambia por completo (efecto avalancha). */
    public static byte[] sha256(byte[] datos) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(datos);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 no disponible", e);
        }
    }

    public static String sha256Hex(byte[] datos) {
        return aHex(sha256(datos));
    }

    /** Reduce a al rango [0, m). Java deja el residuo con el signo del dividendo, por eso se corrige. */
    public static int mod(long a, int m) {
        int r = (int) (a % m);
        return r < 0 ? r + m : r;
    }

    public static int mcd(int a, int b) {
        a = Math.abs(a);
        b = Math.abs(b);
        while (b != 0) {
            int t = a % b;
            a = b;
            b = t;
        }
        return a;
    }

    /** Inverso de a módulo m con Euclides extendido: x tal que a·x ≡ 1 (mod m); existe si mcd(a, m) = 1. */
    public static int inversoModular(int a, int m) {
        int r0 = m, r1 = mod(a, m);
        int t0 = 0, t1 = 1;
        while (r1 != 0) {
            int q = r0 / r1;
            int r2 = r0 - q * r1;
            r0 = r1;
            r1 = r2;
            int t2 = t0 - q * t1;
            t0 = t1;
            t1 = t2;
        }
        if (r0 != 1) throw new ArithmeticException(a + " no tiene inverso módulo " + m + " (mcd = " + r0 + ")");
        return mod(t0, m);
    }
}
