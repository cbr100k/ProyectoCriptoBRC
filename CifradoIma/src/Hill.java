import java.util.function.IntConsumer;

/**
 * Cifrado de Hill sobre bytes: C = K·P (mod 256) y P = K⁻¹·C (mod 256), con K una matriz n×n.
 * K tiene inversa sólo si mcd(det K, 256) = 1, es decir, si el determinante es impar.
 * Incluye los modos ECB, CBC y CFB y el relleno PKCS#7, porque Java no trae Hill.
 */
public final class Hill {

    public static final int MODULO = 256;

    private final int n;
    private final int[][] k;
    private final int[][] kInv;

    public Hill(int[][] matriz) {
        validarCuadrada(matriz);
        this.n = matriz.length;
        this.k = new int[n][n];
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++)
                k[i][j] = Util.mod(matriz[i][j], MODULO);
        this.kInv = inversa(k);
    }

    public int tamanoBloque() { return n; }

    public String nombre() { return "Hill " + n + "x" + n; }

    public int[][] matriz() { return copiar(k); }

    public int[][] matrizInversa() { return copiar(kInv); }

    public void cifrarBloque(byte[] in, int inOff, byte[] out, int outOff) {
        multiplicar(k, in, inOff, out, outOff);
    }

    public void descifrarBloque(byte[] in, int inOff, byte[] out, int outOff) {
        multiplicar(kInv, in, inOff, out, outOff);
    }

    /** out = M · in (mod 256). Usa un temporal por si in y out son el mismo arreglo. */
    private void multiplicar(int[][] m, byte[] in, int inOff, byte[] out, int outOff) {
        int[] res = new int[n];
        for (int i = 0; i < n; i++) {
            int suma = 0;
            for (int j = 0; j < n; j++) suma += m[i][j] * (in[inOff + j] & 0xFF);
            res[i] = suma & 0xFF; // mod 256
        }
        for (int i = 0; i < n; i++) out[outOff + i] = (byte) res[i];
    }

    /** Determinante módulo 256 por cofactores; se reduce en cada paso para no desbordar. */
    public static int determinanteMod(int[][] m) {
        int n = m.length;
        if (n == 1) return Util.mod(m[0][0], MODULO);
        if (n == 2) return Util.mod((long) m[0][0] * m[1][1] - (long) m[0][1] * m[1][0], MODULO);
        long det = 0;
        for (int j = 0; j < n; j++) {
            int signo = (j % 2 == 0) ? 1 : -1;
            det += (long) signo * m[0][j] * determinanteMod(menor(m, 0, j));
            det = Util.mod(det, MODULO);
        }
        return (int) det;
    }

    /** Submatriz que resulta de eliminar la fila f y la columna c. */
    private static int[][] menor(int[][] m, int f, int c) {
        int n = m.length;
        int[][] r = new int[n - 1][n - 1];
        for (int i = 0, ri = 0; i < n; i++) {
            if (i == f) continue;
            for (int j = 0, rj = 0; j < n; j++) {
                if (j == c) continue;
                r[ri][rj++] = m[i][j];
            }
            ri++;
        }
        return r;
    }

    /** ¿Es invertible módulo 256? ⇔ det impar ⇔ mcd(det, 256) = 1. */
    public static boolean esInvertible(int[][] m) {
        return Util.mcd(determinanteMod(m), MODULO) == 1;
    }

    /** K⁻¹ = det(K)⁻¹ · adj(K) (mod 256), con adj(K)[j][i] = (-1)^(i+j) · det(menor(i,j)). */
    public static int[][] inversa(int[][] m) {
        int n = m.length;
        int det = determinanteMod(m);
        if (Util.mcd(det, MODULO) != 1)
            throw new ArithmeticException("La matriz no es invertible módulo 256: det = " + det
                    + " es par (mcd(det, 256) ≠ 1)");
        int detInv = Util.inversoModular(det, MODULO);
        int[][] inv = new int[n][n];
        if (n == 1) {
            inv[0][0] = detInv;
            return inv;
        }
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                int cofactor = determinanteMod(menor(m, i, j));
                if ((i + j) % 2 != 0) cofactor = -cofactor;
                // Transpuesta de la matriz de cofactores = adjunta
                inv[j][i] = Util.mod((long) detInv * cofactor, MODULO);
            }
        }
        return inv;
    }

    /** Producto de matrices mod 256 (para verificar K·K⁻¹ = I). */
    public static int[][] multiplicarMatrices(int[][] a, int[][] b) {
        int n = a.length;
        int[][] r = new int[n][n];
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++) {
                long s = 0;
                for (int t = 0; t < n; t++) s += (long) a[i][t] * b[t][j];
                r[i][j] = Util.mod(s, MODULO);
            }
        return r;
    }

    private static void validarCuadrada(int[][] m) {
        if (m == null || m.length < 2)
            throw new IllegalArgumentException("La matriz de Hill debe ser al menos de 2x2");
        for (int[] fila : m)
            if (fila == null || fila.length != m.length)
                throw new IllegalArgumentException("La matriz de Hill debe ser cuadrada (n x n)");
    }

    private static int[][] copiar(int[][] m) {
        int[][] c = new int[m.length][];
        for (int i = 0; i < m.length; i++) c[i] = m[i].clone();
        return c;
    }

    /** Resultado del descifrado; {@code rellenoValido=false} suele indicar llave o IV incorrectos. */
    public record ResultadoDescifrado(byte[] datos, boolean rellenoValido) { }

    public static byte[] cifrar(Hill c, Modo modo, byte[] datos, byte[] iv, IntConsumer progreso) {
        validarIV(c, modo, iv);
        return switch (modo) {
            case ECB -> ecbCifrar(c, rellenarPKCS7(datos, c.tamanoBloque()), progreso);
            case CBC -> cbcCifrar(c, rellenarPKCS7(datos, c.tamanoBloque()), iv, progreso);
            case CFB -> cfb(c, datos, iv, true, progreso);
        };
    }

    public static ResultadoDescifrado descifrar(Hill c, Modo modo, byte[] cifrado, byte[] iv,
                                                IntConsumer progreso) {
        validarIV(c, modo, iv);
        int b = c.tamanoBloque();
        if (modo.usaRelleno() && cifrado.length % b != 0)
            throw new IllegalArgumentException("La longitud del criptograma (" + cifrado.length
                    + " bytes) no es múltiplo del bloque (" + b + " bytes). ¿Algoritmo o parámetros distintos?");
        return switch (modo) {
            case ECB -> quitarPKCS7(ecbDescifrar(c, cifrado, progreso), b);
            case CBC -> quitarPKCS7(cbcDescifrar(c, cifrado, iv, progreso), b);
            case CFB -> new ResultadoDescifrado(cfb(c, cifrado, iv, false, progreso), true);
        };
    }

    /** C_i = E_K(P_i) */
    private static byte[] ecbCifrar(Hill c, byte[] p, IntConsumer progreso) {
        int b = c.tamanoBloque();
        byte[] salida = new byte[p.length];
        int bloques = p.length / b;
        for (int i = 0; i < bloques; i++) {
            c.cifrarBloque(p, i * b, salida, i * b);
            reportar(progreso, i, bloques);
        }
        return salida;
    }

    /** P_i = D_K(C_i) */
    private static byte[] ecbDescifrar(Hill c, byte[] cif, IntConsumer progreso) {
        int b = c.tamanoBloque();
        byte[] salida = new byte[cif.length];
        int bloques = cif.length / b;
        for (int i = 0; i < bloques; i++) {
            c.descifrarBloque(cif, i * b, salida, i * b);
            reportar(progreso, i, bloques);
        }
        return salida;
    }

    /** C_i = E_K(P_i XOR C_{i-1}), con C_0 = IV */
    private static byte[] cbcCifrar(Hill c, byte[] p, byte[] iv, IntConsumer progreso) {
        int b = c.tamanoBloque();
        byte[] salida = new byte[p.length];
        byte[] anterior = iv.clone();
        byte[] temp = new byte[b];
        int bloques = p.length / b;
        for (int i = 0; i < bloques; i++) {
            for (int j = 0; j < b; j++) temp[j] = (byte) (p[i * b + j] ^ anterior[j]);
            c.cifrarBloque(temp, 0, salida, i * b);
            System.arraycopy(salida, i * b, anterior, 0, b);
            reportar(progreso, i, bloques);
        }
        return salida;
    }

    /** P_i = D_K(C_i) XOR C_{i-1}, con C_0 = IV */
    private static byte[] cbcDescifrar(Hill c, byte[] cif, byte[] iv, IntConsumer progreso) {
        int b = c.tamanoBloque();
        byte[] salida = new byte[cif.length];
        byte[] temp = new byte[b];
        int bloques = cif.length / b;
        for (int i = 0; i < bloques; i++) {
            c.descifrarBloque(cif, i * b, temp, 0);
            for (int j = 0; j < b; j++) {
                byte previo = (i == 0) ? iv[j] : cif[(i - 1) * b + j];
                salida[i * b + j] = (byte) (temp[j] ^ previo);
            }
            reportar(progreso, i, bloques);
        }
        return salida;
    }

    /**
     * CFB. Cifrar: C_i = P_i XOR E_K(C_{i-1}). Descifrar: P_i = C_i XOR E_K(C_{i-1}) (también usa E_K, no D_K).
     * Siempre se retroalimenta el criptograma.
     */
    private static byte[] cfb(Hill c, byte[] entrada, byte[] iv, boolean cifrar, IntConsumer progreso) {
        int b = c.tamanoBloque();
        byte[] salida = new byte[entrada.length];
        byte[] registro = iv.clone();   // C_{i-1}
        byte[] flujo = new byte[b];     // E_K(C_{i-1})
        int bloques = (entrada.length + b - 1) / b;
        for (int i = 0; i < bloques; i++) {
            c.cifrarBloque(registro, 0, flujo, 0);
            int inicio = i * b;
            int largo = Math.min(b, entrada.length - inicio);
            for (int j = 0; j < largo; j++) salida[inicio + j] = (byte) (entrada[inicio + j] ^ flujo[j]);
            // El registro se actualiza con el criptograma (salida al cifrar, entrada al descifrar)
            byte[] criptograma = cifrar ? salida : entrada;
            if (largo == b) System.arraycopy(criptograma, inicio, registro, 0, b);
            reportar(progreso, i, bloques);
        }
        return salida;
    }

    public static byte[] rellenarPKCS7(byte[] datos, int b) {
        if (b < 1 || b > 255) throw new IllegalArgumentException("Tamaño de bloque inválido para PKCS#7");
        int r = b - (datos.length % b);   // entre 1 y b
        byte[] salida = java.util.Arrays.copyOf(datos, datos.length + r);
        for (int i = datos.length; i < salida.length; i++) salida[i] = (byte) r;
        return salida;
    }

    /** Quita el relleno PKCS#7. Si es inválido (llave o IV incorrectos) devuelve los datos sin recortar. */
    public static ResultadoDescifrado quitarPKCS7(byte[] datos, int b) {
        if (datos.length == 0) return new ResultadoDescifrado(datos, false);
        int r = datos[datos.length - 1] & 0xFF;
        boolean valido = r >= 1 && r <= b && r <= datos.length;
        if (valido) {
            for (int i = datos.length - r; i < datos.length; i++) {
                if ((datos[i] & 0xFF) != r) { valido = false; break; }
            }
        }
        if (!valido) return new ResultadoDescifrado(datos, false);
        return new ResultadoDescifrado(java.util.Arrays.copyOf(datos, datos.length - r), true);
    }

    private static void validarIV(Hill c, Modo modo, byte[] iv) {
        if (!modo.usaIV()) return;
        if (iv == null || iv.length != c.tamanoBloque())
            throw new IllegalArgumentException("El modo " + modo + " requiere un IV de " + c.tamanoBloque()
                    + " bytes (" + (c.tamanoBloque() * 2) + " dígitos hexadecimales) para " + c.nombre());
    }

    private static void reportar(IntConsumer progreso, int i, int total) {
        if (progreso != null && (i % 4096 == 0 || i == total - 1))
            progreso.accept((int) ((i + 1) * 100L / Math.max(1, total)));
    }
}
