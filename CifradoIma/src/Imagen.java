import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Iterator;
import java.util.Locale;
import java.util.Set;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;

/** Lectura de imágenes y conversión píxeles ↔ bytes: 3 bytes (R, G, B) por píxel, fila por fila. */
public final class Imagen {

    public static final Set<String> EXTENSIONES = Set.of("bmp", "png", "jpg", "jpeg");

    private Imagen() { }

    public record InfoImagen(File archivo, byte[] bytesArchivo, BufferedImage imagen, String formato) {
        public int ancho() { return imagen.getWidth(); }
        public int alto() { return imagen.getHeight(); }
        public long tamanoBytes() { return bytesArchivo.length; }
        public long pixeles() { return (long) ancho() * alto(); }
    }

    /** Lee una imagen BMP, PNG, JPG o JPEG y conserva también los bytes crudos del archivo. */
    public static InfoImagen leer(File archivo) throws IOException {
        String ext = extension(archivo.getName());
        if (!EXTENSIONES.contains(ext))
            throw new IOException("Formato no soportado: ." + ext + " (use BMP, PNG, JPG o JPEG)");
        byte[] bytes = Files.readAllBytes(archivo.toPath());
        return desdeBytesArchivo(archivo, bytes);
    }

    /** Decodifica los bytes de un archivo de imagen (también se usa al recuperar en modo "archivo"). */
    public static InfoImagen desdeBytesArchivo(File archivo, byte[] bytes) throws IOException {
        String formato = "desconocido";
        try (ImageInputStream iis = ImageIO.createImageInputStream(new ByteArrayInputStream(bytes))) {
            Iterator<ImageReader> lectores = ImageIO.getImageReaders(iis);
            if (lectores.hasNext()) formato = lectores.next().getFormatName().toUpperCase(Locale.ROOT);
        }
        BufferedImage img = ImageIO.read(new ByteArrayInputStream(bytes));
        if (img == null) throw new IOException("No se pudo decodificar la imagen (¿archivo dañado o datos mal descifrados?)");
        return new InfoImagen(archivo, bytes, img, formato);
    }

    /** Componentes [R, G, B] del píxel (x, y). */
    public static int[] rgb(BufferedImage img, int x, int y) {
        int p = img.getRGB(x, y);
        return new int[]{(p >>> 16) & 0xFF, (p >>> 8) & 0xFF, p & 0xFF};
    }

    /** Convierte la imagen en la secuencia R,G,B,R,G,B,... (3 bytes por píxel). */
    public static byte[] aBytesRGB(BufferedImage img) {
        int w = img.getWidth(), h = img.getHeight();
        int[] pix = img.getRGB(0, 0, w, h, null, 0, w);
        byte[] salida = new byte[pix.length * 3];
        for (int i = 0; i < pix.length; i++) {
            int p = pix[i];
            salida[3 * i] = (byte) (p >>> 16);
            salida[3 * i + 1] = (byte) (p >>> 8);
            salida[3 * i + 2] = (byte) p;
        }
        return salida;
    }

    /** Reconstruye una imagen W×H desde la secuencia RGB (los bytes sobrantes, como el relleno, se ignoran). */
    public static BufferedImage desdeBytesRGB(byte[] datos, int ancho, int alto) {
        BufferedImage img = new BufferedImage(ancho, alto, BufferedImage.TYPE_INT_RGB);
        int total = ancho * alto;
        int[] pix = new int[total];
        for (int i = 0; i < total; i++) {
            int r = 3 * i < datos.length ? datos[3 * i] & 0xFF : 0;
            int g = 3 * i + 1 < datos.length ? datos[3 * i + 1] & 0xFF : 0;
            int b = 3 * i + 2 < datos.length ? datos[3 * i + 2] & 0xFF : 0;
            pix[i] = (r << 16) | (g << 8) | b;
        }
        img.setRGB(0, 0, ancho, alto, pix, 0, ancho);
        return img;
    }

    /** Muestra bytes arbitrarios como una imagen cuadrada (para visualizar el cifrado de un archivo). */
    public static BufferedImage visualizarComoCuadrado(byte[] datos) {
        int pixeles = Math.max(1, (datos.length + 2) / 3);
        int lado = (int) Math.ceil(Math.sqrt(pixeles));
        int alto = (pixeles + lado - 1) / lado;
        return desdeBytesRGB(datos, lado, alto);
    }

    public record Diferencias(BufferedImage mapa, long pixelesDistintos, long total, int diferenciaMaxima) { }

    /** Mapa de diferencias |A - B| por canal (×8 para que se note); negro = imágenes idénticas. */
    public static Diferencias comparar(BufferedImage a, BufferedImage b) {
        int w = a.getWidth(), h = a.getHeight();
        if (b.getWidth() != w || b.getHeight() != h)
            throw new IllegalArgumentException("Las imágenes tienen dimensiones distintas");
        int[] pa = a.getRGB(0, 0, w, h, null, 0, w);
        int[] pb = b.getRGB(0, 0, w, h, null, 0, w);
        int[] pm = new int[pa.length];
        long distintos = 0;
        int max = 0;
        for (int i = 0; i < pa.length; i++) {
            int dr = Math.abs(((pa[i] >>> 16) & 0xFF) - ((pb[i] >>> 16) & 0xFF));
            int dg = Math.abs(((pa[i] >>> 8) & 0xFF) - ((pb[i] >>> 8) & 0xFF));
            int db = Math.abs((pa[i] & 0xFF) - (pb[i] & 0xFF));
            if ((dr | dg | db) != 0) distintos++;
            max = Math.max(max, Math.max(dr, Math.max(dg, db)));
            pm[i] = (Math.min(255, dr * 8) << 16) | (Math.min(255, dg * 8) << 8) | Math.min(255, db * 8);
        }
        BufferedImage mapa = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        mapa.setRGB(0, 0, w, h, pm, 0, w);
        return new Diferencias(mapa, distintos, pa.length, max);
    }

    /** Guarda una imagen; el formato se toma de la extensión (png, bmp, jpg). */
    public static void guardar(BufferedImage img, File destino) throws IOException {
        String ext = extension(destino.getName());
        String formato = switch (ext) {
            case "bmp" -> "bmp";
            case "jpg", "jpeg" -> "jpg";
            default -> "png";
        };
        if (!ImageIO.write(img, formato, destino))
            throw new IOException("No hay un escritor de imágenes para el formato " + formato);
    }

    public static String extension(String nombre) {
        int p = nombre.lastIndexOf('.');
        return p < 0 ? "" : nombre.substring(p + 1).toLowerCase(Locale.ROOT);
    }
}
