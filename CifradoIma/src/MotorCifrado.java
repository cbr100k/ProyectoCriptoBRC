import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.util.function.IntConsumer;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Motor de cifrado: DES y AES con javax.crypto.Cipher ("ALG/MODO/RELLENO"), RSA con Cipher por bloques,
 * y Hill con la implementación propia de Hill.java.
 */
public final class MotorCifrado {

    private static final int TROZO = 64 * 1024;

    private MotorCifrado() { }

    /** Resultado de descifrar: datos y si el relleno fue válido (false casi siempre = llave o IV incorrectos). */
    public record Resultado(byte[] datos, boolean integro) { }

    /** Transformación para DES/AES. ECB y CBC llevan PKCS5Padding (igual a PKCS#7); CFB no necesita relleno. */
    public static String transformacion(Algoritmo alg, Modo modo, boolean conRelleno) {
        String relleno = (modo.usaRelleno() && conRelleno) ? "PKCS5Padding" : "NoPadding";
        return alg.name() + "/" + modo.name() + "/" + relleno;
    }

    public static byte[] cifrar(Algoritmo alg, Modo modo, String textoLlave, byte[] iv, byte[] datos,
                                IntConsumer progreso) {
        try {
            return switch (alg) {
                case HILL -> Hill.cifrar(new Hill(Llaves.parsearHill(textoLlave)), modo, datos,
                        modo.usaIV() ? iv : null, progreso);
                case DES, AES -> procesarJCE(crearCipher(alg, modo, textoLlave, iv, Cipher.ENCRYPT_MODE, true),
                        datos, progreso);
                case RSA -> cifrarRSA(datos, Llaves.parsearRSA(textoLlave).publica(), progreso);
            };
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
    }

    public static Resultado descifrar(Algoritmo alg, Modo modo, String textoLlave, byte[] iv, byte[] cifrado,
                                      int longitudOriginal, IntConsumer progreso) {
        try {
            switch (alg) {
                case HILL -> {
                    Hill.ResultadoDescifrado r = Hill.descifrar(
                            new Hill(Llaves.parsearHill(textoLlave)), modo, cifrado, modo.usaIV() ? iv : null, progreso);
                    return new Resultado(r.datos(), r.rellenoValido());
                }
                case DES, AES -> {
                    try {
                        Cipher c = crearCipher(alg, modo, textoLlave, iv, Cipher.DECRYPT_MODE, true);
                        return new Resultado(procesarJCE(c, cifrado, progreso), true);
                    } catch (BadPaddingException e) {
                        // Relleno inválido = llave o IV equivocados: se descifra sin quitar relleno para mostrar la basura
                        Cipher c = crearCipher(alg, modo, textoLlave, iv, Cipher.DECRYPT_MODE, false);
                        return new Resultado(procesarJCE(c, cifrado, progreso), false);
                    }
                }
                case RSA -> {
                    try {
                        return new Resultado(descifrarRSA(cifrado, Llaves.parsearRSA(textoLlave).privada(), progreso), true);
                    } catch (BadPaddingException e) {
                        throw new IllegalArgumentException("El relleno PKCS#1 no es válido: la llave privada no corresponde "
                                + "a la pública con la que se cifró", e);
                    }
                }
                default -> throw new IllegalStateException();
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
    }

    /** Crea e inicializa el Cipher de DES o AES (la llave se captura en hexadecimal). */
    private static Cipher crearCipher(Algoritmo alg, Modo modo, String textoLlave, byte[] iv, int operacion,
                                      boolean conRelleno) throws GeneralSecurityException {
        byte[] llave = Util.desdeHex(textoLlave);
        int esperada = alg == Algoritmo.DES ? 8 : llave.length;
        if (llave.length != esperada || (alg == Algoritmo.AES && llave.length != 16 && llave.length != 24 && llave.length != 32))
            throw new IllegalArgumentException("Longitud de llave inválida para " + alg.name() + ": " + llave.length + " bytes");
        Cipher c = Cipher.getInstance(transformacion(alg, modo, conRelleno));
        SecretKeySpec k = new SecretKeySpec(llave, alg.name());
        if (modo.usaIV()) {
            if (iv == null || iv.length != c.getBlockSize())
                throw new IllegalArgumentException("El modo " + modo + " requiere un IV de " + c.getBlockSize() + " bytes");
            c.init(operacion, k, new IvParameterSpec(iv));
        } else {
            c.init(operacion, k);
        }
        return c;
    }

    /** Pasa los datos por el Cipher en trozos (update…update, doFinal) para reportar el avance. */
    private static byte[] procesarJCE(Cipher c, byte[] datos, IntConsumer progreso) throws GeneralSecurityException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream(datos.length + 32);
        for (int off = 0; off < datos.length; off += TROZO) {
            int largo = Math.min(TROZO, datos.length - off);
            byte[] parcial = c.update(datos, off, largo);
            if (parcial != null) salida.writeBytes(parcial);
            if (progreso != null) progreso.accept((int) ((off + largo) * 100L / datos.length));
        }
        salida.writeBytes(c.doFinal());
        return salida.toByteArray();
    }

    /*
     * RSA: c = m^e mod n, m = c^d mod n. Sólo cifra mensajes menores que n, así que la imagen se corta en trozos.
     * Si n ocupa k bytes, cada trozo lleva hasta k − 11 bytes de datos (11 son del relleno aleatorio PKCS#1)
     * y produce k bytes cifrados. "ECB" en el nombre es sólo la convención de Java: RSA no usa modos.
     */

    public static final String TRANSFORMACION_RSA = "RSA/ECB/PKCS1Padding";
    public static final int BYTES_RELLENO = 11;

    /** Bytes que ocupa el módulo n. */
    public static int bytesModulo(BigInteger n) {
        return (n.bitLength() + 7) / 8;
    }

    /** Bytes de datos que caben en cada bloque (k − 11). */
    public static int bytesPorBloqueClaro(BigInteger n) {
        return bytesModulo(n) - BYTES_RELLENO;
    }

    /** Cifra una secuencia arbitraria de bytes, trozo por trozo. */
    public static byte[] cifrarRSA(byte[] datos, PublicKey llave, IntConsumer progreso) throws GeneralSecurityException {
        BigInteger n = ((RSAKey) llave).getModulus();
        int tamClaro = bytesPorBloqueClaro(n);
        Cipher c = Cipher.getInstance(TRANSFORMACION_RSA);
        c.init(Cipher.ENCRYPT_MODE, llave);
        int bloques = Math.max(1, (datos.length + tamClaro - 1) / tamClaro);
        ByteArrayOutputStream salida = new ByteArrayOutputStream(bloques * bytesModulo(n));
        for (int b = 0; b < bloques; b++) {
            int inicio = b * tamClaro;
            int largo = Math.min(tamClaro, datos.length - inicio);
            salida.writeBytes(c.doFinal(datos, inicio, largo)); // siempre k bytes
            reportar(progreso, b, bloques);
        }
        return salida.toByteArray();
    }

    /** Descifra bloque por bloque (cada bloque cifrado mide exactamente k bytes). */
    public static byte[] descifrarRSA(byte[] cifrado, PrivateKey llave, IntConsumer progreso) throws GeneralSecurityException {
        int k = bytesModulo(((RSAKey) llave).getModulus());
        if (cifrado.length % k != 0)
            throw new IllegalArgumentException("La longitud del criptograma (" + cifrado.length
                    + ") no es múltiplo del tamaño del módulo (" + k + " bytes). ¿Llave equivocada?");
        Cipher c = Cipher.getInstance(TRANSFORMACION_RSA);
        c.init(Cipher.DECRYPT_MODE, llave);
        int bloques = cifrado.length / k;
        ByteArrayOutputStream salida = new ByteArrayOutputStream(bloques * k);
        for (int b = 0; b < bloques; b++) {
            // Si la llave no es la correcta, el relleno PKCS#1 no cuadra y doFinal lanza BadPaddingException
            salida.writeBytes(c.doFinal(cifrado, b * k, k));
            reportar(progreso, b, bloques);
        }
        return salida.toByteArray();
    }

    private static void reportar(IntConsumer progreso, int i, int total) {
        if (progreso != null && (i % 64 == 0 || i == total - 1))
            progreso.accept((int) ((i + 1) * 100L / total));
    }
}
