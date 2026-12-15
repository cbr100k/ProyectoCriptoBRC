import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/**
 * Archivo .cimg: cabecera con lo necesario para descifrar (algoritmo, modo, parámetro, dimensiones, IV,
 * SHA-256 del original) + el criptograma. La llave NUNCA se guarda: es el único secreto (Kerckhoffs).
 */
public record ArchivoCifrado(
        Algoritmo algoritmo,
        Modo modo,
        Origen origen,
        int parametro,
        int ancho,
        int alto,
        String nombreOriginal,
        String formatoOriginal,
        int longitudOriginal,
        byte[] sha256Original,
        byte[] iv,
        byte[] cifrado) {

    private static final int MAGICO = 0x43494D47; // "CIMG"
    private static final byte VERSION = 1;

    public void escribir(File destino) throws IOException {
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(destino)))) {
            out.writeInt(MAGICO);
            out.writeByte(VERSION);
            out.writeUTF(algoritmo.name());
            out.writeUTF(modo == null ? "" : modo.name());
            out.writeUTF(origen.name());
            out.writeInt(parametro);
            out.writeInt(ancho);
            out.writeInt(alto);
            out.writeUTF(nombreOriginal);
            out.writeUTF(formatoOriginal);
            out.writeInt(longitudOriginal);
            out.write(sha256Original);
            out.writeInt(iv == null ? 0 : iv.length);
            if (iv != null) out.write(iv);
            out.writeInt(cifrado.length);
            out.write(cifrado);
        }
    }

    public static ArchivoCifrado leer(File origenArchivo) throws IOException {
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(new FileInputStream(origenArchivo)))) {
            if (in.readInt() != MAGICO) throw new IOException("El archivo no es un contenedor .cimg de esta aplicación");
            byte version = in.readByte();
            if (version != VERSION) throw new IOException("Versión de contenedor no soportada: " + version);
            Algoritmo alg = Algoritmo.valueOf(in.readUTF());
            String m = in.readUTF();
            Modo modo = m.isEmpty() ? null : Modo.valueOf(m);
            Origen origen = Origen.valueOf(in.readUTF());
            int parametro = in.readInt();
            int ancho = in.readInt();
            int alto = in.readInt();
            String nombre = in.readUTF();
            String formato = in.readUTF();
            int longitud = in.readInt();
            byte[] sha = in.readNBytes(32);
            int lenIv = in.readInt();
            byte[] iv = lenIv == 0 ? null : in.readNBytes(lenIv);
            int lenC = in.readInt();
            if (lenC < 0) throw new IOException("Contenedor dañado");
            byte[] c = in.readNBytes(lenC);
            if (c.length != lenC) throw new IOException("Contenedor incompleto");
            return new ArchivoCifrado(alg, modo, origen, parametro, ancho, alto, nombre, formato, longitud, sha, iv, c);
        } catch (IllegalArgumentException e) {
            throw new IOException("Cabecera del contenedor inválida: " + e.getMessage(), e);
        }
    }

    /** Qué se cifra: los píxeles RGB (se puede ver como imagen) o el archivo completo (se recupera byte a byte). */
    public enum Origen {

        PIXELES("Píxeles RGB"),

        ARCHIVO("Archivo completo");

        private final String etiqueta;

        Origen(String etiqueta) { this.etiqueta = etiqueta; }

        @Override public String toString() { return etiqueta; }
    }
}
