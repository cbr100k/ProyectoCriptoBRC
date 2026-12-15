import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.DESKeySpec;

/** Generación, validación y formato de texto de las llaves de los cuatro algoritmos. */
public final class Llaves {

    private static final SecureRandom RND = new SecureRandom();

    /** Exponente público estándar F4 = 2^16 + 1: primo y con sólo dos bits en 1 (cifrado rápido). */
    public static final BigInteger E_ESTANDAR = RSAKeyGenParameterSpec.F4;

    private Llaves() { }

    /** Vector de inicialización aleatorio del tamaño del bloque. Es público, pero debe ser impredecible. */
    public static byte[] generarIV(int tamanoBloque) {
        byte[] iv = new byte[tamanoBloque];
        RND.nextBytes(iv);
        return iv;
    }

    /** KeyGenerator("DES") da 8 bytes con paridad impar y descarta las llaves débiles y semidébiles. */
    public static byte[] generarDES() {
        try {
            KeyGenerator kg = KeyGenerator.getInstance("DES");
            kg.init(56, RND);
            return kg.generateKey().getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("DES no disponible en esta JVM", e);
        }
    }

    public static Validacion validarDES(byte[] k) {
        Validacion v = new Validacion();
        if (k.length != 8) return v.error("La llave DES debe medir 8 bytes (16 dígitos hex); mide " + k.length);
        v.ok("Longitud: 64 bits (56 efectivos + 8 de paridad)");
        try {
            if (DESKeySpec.isParityAdjusted(k, 0)) v.ok("Paridad impar correcta en los 8 bytes");
            else v.advertencia("Algún byte no tiene paridad impar (DES ignora esos bits)");
            if (DESKeySpec.isWeak(k, 0)) v.error("Es una llave débil o semidébil de DES: rechazada");
            else v.ok("No es llave débil ni semidébil");
        } catch (GeneralSecurityException e) {
            v.error("Llave inválida: " + e.getMessage());
        }
        return v;
    }

    public static byte[] generarAES(int bits) {
        if (bits != 128 && bits != 192 && bits != 256)
            throw new IllegalArgumentException("AES admite 128, 192 o 256 bits");
        try {
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(bits, RND);
            return kg.generateKey().getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES no disponible en esta JVM", e);
        }
    }

    public static Validacion validarAES(byte[] k, int bitsEsperados) {
        Validacion v = new Validacion();
        int bits = k.length * 8;
        if (bits != 128 && bits != 192 && bits != 256)
            return v.error("Una llave AES debe medir 16, 24 o 32 bytes; mide " + k.length + " bytes");
        if (bits != bitsEsperados)
            v.error("La llave mide " + bits + " bits pero se configuró AES-" + bitsEsperados);
        else v.ok("Longitud: " + bits + " bits → " + (bits / 32 + 6) + " rondas");
        boolean todosIguales = true;
        for (byte b : k) if (b != k[0]) { todosIguales = false; break; }
        if (todosIguales) v.advertencia("Todos los bytes son iguales: llave de muy baja entropía");
        else v.ok("La llave no es trivial");
        return v;
    }

    /** Genera una matriz n×n aleatoria con determinante impar (invertible módulo 256). */
    public static int[][] generarHill(int n) {
        while (true) {
            int[][] m = new int[n][n];
            for (int i = 0; i < n; i++)
                for (int j = 0; j < n; j++) m[i][j] = RND.nextInt(256);
            if (Hill.esInvertible(m)) return m;
        }
    }

    public static Validacion validarHill(int[][] m, int nEsperado) {
        Validacion v = new Validacion();
        int n = m.length;
        for (int[] fila : m)
            if (fila.length != n) return v.error("La matriz no es cuadrada");
        if (n != nEsperado) v.error("La matriz es de " + n + "x" + n + " pero el tamaño de bloque configurado es "
                + nEsperado);
        else v.ok("Matriz cuadrada de " + n + "x" + n + " (bloques de " + n + " bytes)");
        for (int[] fila : m)
            for (int x : fila)
                if (x < 0 || x > 255) { v.advertencia("Hay valores fuera de [0, 255]; se reducirán módulo 256"); break; }
        int det = Hill.determinanteMod(m);
        int g = Util.mcd(det, 256);
        if (g != 1) return v.error("det(K) mod 256 = " + det + "; mcd(" + det + ", 256) = " + g
                + " ≠ 1 → la matriz NO es invertible (el determinante debe ser impar)");
        v.ok("det(K) mod 256 = " + det + " (impar) → mcd = 1");
        int detInv = Util.inversoModular(det, 256);
        v.ok("det(K)⁻¹ mod 256 = " + detInv + "  (" + det + "·" + detInv + " ≡ 1 mod 256)");
        int[][] inv = Hill.inversa(m);
        int[][] identidad = Hill.multiplicarMatrices(m, inv);
        boolean esI = true;
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++)
                if (identidad[i][j] != (i == j ? 1 : 0)) esI = false;
        if (esI) v.ok("Se verificó K·K⁻¹ ≡ I (mod 256). K⁻¹ =\n" + formatearHill(inv));
        else v.error("K·K⁻¹ no dio la identidad (error interno)");
        return v;
    }

    public static String formatearHill(int[][] m) {
        StringBuilder sb = new StringBuilder();
        for (int[] fila : m) {
            for (int j = 0; j < fila.length; j++) {
                if (j > 0) sb.append(' ');
                sb.append(String.format("%3d", fila[j]));
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    /** Lee una matriz escrita fila por fila (números separados por espacios, comas o ';'). */
    public static int[][] parsearHill(String texto) {
        List<int[]> filas = new ArrayList<>();
        for (String linea : texto.split("\\R")) {
            String l = linea.replaceAll("#.*", "").trim();
            if (l.isEmpty()) continue;
            String[] partes = l.split("[\\s,;]+");
            int[] fila = new int[partes.length];
            for (int i = 0; i < partes.length; i++) {
                try {
                    fila[i] = Integer.parseInt(partes[i]);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Valor no numérico en la matriz de Hill: '" + partes[i] + "'");
                }
            }
            filas.add(fila);
        }
        if (filas.isEmpty()) throw new IllegalArgumentException("La matriz de Hill está vacía");
        return filas.toArray(new int[0][]);
    }

    /** Los parámetros de una llave RSA, como se muestran en la interfaz (los privados pueden faltar). */
    public record DatosRSA(BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q) {

        /** Construye la llave pública de Java a partir de (n, e). */
        public PublicKey publica() {
            if (n == null || e == null) throw new IllegalArgumentException("Faltan n y/o e para la llave pública");
            try {
                return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
            } catch (GeneralSecurityException ex) {
                throw new IllegalArgumentException("Llave pública RSA inválida: " + ex.getMessage(), ex);
            }
        }

        public boolean tienePrivada() { return n != null && d != null; }

        /** Llave privada de Java; con p y q se arma la versión CRT, que descifra unas 4 veces más rápido. */
        public PrivateKey privada() {
            if (!tienePrivada()) throw new IllegalArgumentException("Falta d: no se tiene la llave privada");
            try {
                KeyFactory kf = KeyFactory.getInstance("RSA");
                if (p == null || q == null) return kf.generatePrivate(new RSAPrivateKeySpec(n, d));
                BigInteger dP = d.mod(p.subtract(BigInteger.ONE));
                BigInteger dQ = d.mod(q.subtract(BigInteger.ONE));
                BigInteger qInv = q.modInverse(p);
                return kf.generatePrivate(new RSAPrivateCrtKeySpec(n, e, d, p, q, dP, dQ, qInv));
            } catch (GeneralSecurityException | ArithmeticException ex) {
                throw new IllegalArgumentException("Llave privada RSA inválida: " + ex.getMessage(), ex);
            }
        }
    }

    /** KeyPairGenerator("RSA"): p y q primos, n = p·q, e = 65537, d = e⁻¹ mod λ(n). */
    public static DatosRSA generarRSA(int bits) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(new RSAKeyGenParameterSpec(bits, E_ESTANDAR), RND);
            KeyPair par = kpg.generateKeyPair();
            RSAPublicKey pub = (RSAPublicKey) par.getPublic();
            RSAPrivateCrtKey priv = (RSAPrivateCrtKey) par.getPrivate();
            return new DatosRSA(pub.getModulus(), pub.getPublicExponent(), priv.getPrivateExponent(),
                    priv.getPrimeP(), priv.getPrimeQ());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se pudo generar el par RSA: " + e.getMessage(), e);
        }
    }

    public static Validacion validarRSA(DatosRSA k, int bitsEsperados) {
        Validacion v = new Validacion();
        if (k.n() == null || k.e() == null) return v.error("Faltan n y/o e");
        int bits = k.n().bitLength();
        if (bits != bitsEsperados) v.advertencia("El módulo tiene " + bits + " bits; se configuró RSA-" + bitsEsperados);
        else v.ok("Módulo n de " + bits + " bits (" + MotorCifrado.bytesModulo(k.n()) + " bytes; bloques de "
                + MotorCifrado.bytesPorBloqueClaro(k.n()) + " bytes de imagen + 11 de relleno PKCS#1)");
        if (bits < 2048) v.advertencia("Un módulo menor a 2048 bits no se considera seguro hoy (sólo para práctica)");
        if (k.e().compareTo(BigInteger.ONE) <= 0 || k.e().compareTo(k.n()) >= 0) v.error("e debe cumplir 1 < e < n");
        if (k.p() != null && k.q() != null) {
            if (!k.p().isProbablePrime(100)) v.error("p no es primo");
            else v.ok("p es primo (prueba probabilística, error < 2⁻¹⁰⁰)");
            if (!k.q().isProbablePrime(100)) v.error("q no es primo");
            else v.ok("q es primo (prueba probabilística, error < 2⁻¹⁰⁰)");
            if (k.p().equals(k.q())) v.error("p y q deben ser distintos");
            if (!k.p().multiply(k.q()).equals(k.n())) return v.error("n ≠ p·q");
            v.ok("n = p·q");
            BigInteger p1 = k.p().subtract(BigInteger.ONE), q1 = k.q().subtract(BigInteger.ONE);
            BigInteger phi = p1.multiply(q1);
            BigInteger lambda = phi.divide(p1.gcd(q1)); // λ(n) = mcm(p−1, q−1)
            BigInteger g = k.e().gcd(phi);
            if (!g.equals(BigInteger.ONE)) return v.error("mcd(e, φ(n)) = " + g + " ≠ 1");
            v.ok("mcd(e, φ(n)) = 1");
            if (k.d() != null) {
                // d es válido si e·d ≡ 1 (mod λ(n)); Java calcula d módulo λ(n), que divide a φ(n)
                if (k.e().multiply(k.d()).mod(lambda).equals(BigInteger.ONE))
                    v.ok("e·d ≡ 1 (mod λ(n)), con λ(n) = mcm(p−1, q−1)");
                else v.error("e·d no es congruente con 1 módulo λ(n)");
            }
        } else if (k.d() == null) {
            v.ok("Sólo llave pública: sirve para cifrar, no para descifrar");
        } else {
            v.advertencia("No se incluyeron p y q: no se puede verificar e·d ni descifrar con CRT");
        }
        if (v.esValida() && k.tienePrivada()) {
            try {
                byte[] m = generarIV(16);
                Cipher c = Cipher.getInstance(MotorCifrado.TRANSFORMACION_RSA);
                c.init(Cipher.ENCRYPT_MODE, k.publica());
                byte[] cif = c.doFinal(m);
                c.init(Cipher.DECRYPT_MODE, k.privada());
                if (Arrays.equals(c.doFinal(cif), m)) v.ok("Prueba de cifrar y descifrar superada");
                else v.error("La prueba de cifrado/descifrado falló");
            } catch (GeneralSecurityException | IllegalArgumentException ex) {
                v.error("La prueba de cifrado/descifrado falló: " + ex.getMessage());
            }
        }
        return v;
    }

    public static String formatearRSA(DatosRSA k) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Llave RSA (valores en decimal)\n");
        sb.append("n = ").append(k.n()).append('\n');
        sb.append("e = ").append(k.e()).append('\n');
        if (k.d() != null) sb.append("d = ").append(k.d()).append('\n');
        if (k.p() != null) sb.append("p = ").append(k.p()).append('\n');
        if (k.q() != null) sb.append("q = ").append(k.q()).append('\n');
        return sb.toString();
    }

    /** Lee líneas "nombre = valor" (decimal, o hexadecimal con prefijo 0x). */
    public static DatosRSA parsearRSA(String texto) {
        Map<String, BigInteger> vals = new HashMap<>();
        for (String linea : texto.split("\\R")) {
            String l = linea.replaceAll("#.*", "").trim();
            if (l.isEmpty()) continue;
            int igual = l.indexOf('=');
            if (igual < 0) throw new IllegalArgumentException("Línea sin '=' en la llave RSA: " + l);
            String nombre = l.substring(0, igual).trim().toLowerCase();
            String valor = l.substring(igual + 1).replaceAll("\\s", "");
            try {
                BigInteger x = valor.startsWith("0x") || valor.startsWith("0X")
                        ? new BigInteger(valor.substring(2), 16) : new BigInteger(valor);
                vals.put(nombre, x);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Valor inválido para '" + nombre + "' en la llave RSA");
            }
        }
        return new DatosRSA(vals.get("n"), vals.get("e"), vals.get("d"), vals.get("p"), vals.get("q"));
    }

    /** Resultado de validar una llave: lista de ✓ (correcto), ⚠ (advertencia) y ✗ (error). */
    public static final class Validacion {

        private final List<String> mensajes = new ArrayList<>();
        private boolean valida = true;

        public Validacion ok(String m) { mensajes.add("✓ " + m); return this; }

        public Validacion advertencia(String m) { mensajes.add("⚠ " + m); return this; }

        public Validacion error(String m) { mensajes.add("✗ " + m); valida = false; return this; }

        public boolean esValida() { return valida; }

        public List<String> mensajes() { return mensajes; }

        @Override
        public String toString() {
            return String.join("\n", mensajes);
        }
    }
}
