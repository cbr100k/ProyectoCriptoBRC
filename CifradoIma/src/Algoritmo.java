/** Algoritmos disponibles y el parámetro configurable de cada uno. */
public enum Algoritmo {

    HILL("Hill (clásico)", "Tamaño de bloque n", new int[]{2, 3, 4}, 3,
            "Cifrado clásico por sustitución poligráfica lineal: C = K·P mod 256."),
    DES("DES (simétrico)", "Longitud de llave (bits)", new int[]{64}, 64,
            "Red de Feistel de 16 rondas, bloque de 64 bits, llave de 56 bits efectivos."),
    AES("AES (simétrico)", "Longitud de llave (bits)", new int[]{128, 192, 256}, 128,
            "Red de sustitución-permutación, bloque de 128 bits, 10/12/14 rondas."),
    RSA("RSA (asimétrico)", "Tamaño del módulo n (bits)", new int[]{512, 1024, 2048}, 1024,
            "Llave pública: c = m^e mod n, con relleno aleatorio PKCS#1 v1.5. Seguridad basada en la dificultad de factorizar n.");

    private final String etiqueta;
    private final String nombreParametro;
    private final int[] opciones;
    private final int porDefecto;
    private final String descripcion;

    Algoritmo(String etiqueta, String nombreParametro, int[] opciones, int porDefecto, String descripcion) {
        this.etiqueta = etiqueta;
        this.nombreParametro = nombreParametro;
        this.opciones = opciones;
        this.porDefecto = porDefecto;
        this.descripcion = descripcion;
    }

    /** Hill, DES y AES admiten modos de operación; RSA no. */
    public boolean usaModos() { return this != RSA; }

    public String nombreParametro() { return nombreParametro; }

    public int[] opciones() { return opciones.clone(); }

    public int porDefecto() { return porDefecto; }

    public String descripcion() { return descripcion; }

    /** Tamaño de bloque en bytes para un parámetro dado (sólo cifradores de bloque). */
    public int tamanoBloque(int parametro) {
        return switch (this) {
            case HILL -> parametro;
            case DES -> 8;
            case AES -> 16;
            case RSA -> -1;
        };
    }

    @Override public String toString() { return etiqueta; }
}
