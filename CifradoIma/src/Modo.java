/** Modos de operación soportados para los cifradores de bloque (DES, AES, Hill). */
public enum Modo {

    ECB("ECB — Electronic Codebook",
            "C_i = E_K(P_i). Cada bloque es independiente: bloques iguales producen criptogramas iguales "
                    + "(se ven los contornos de la imagen). No usa IV. Requiere relleno."),
    CBC("CBC — Cipher Block Chaining",
            "C_i = E_K(P_i XOR C_{i-1}), C_0 = IV. Encadena los bloques y oculta patrones. "
                    + "Cifrado secuencial, descifrado paralelizable. Requiere relleno e IV impredecible."),
    CFB("CFB — Cipher Feedback",
            "C_i = P_i XOR E_K(C_{i-1}), C_0 = IV. Convierte el cifrador de bloque en uno de flujo "
                    + "autosincronizable: no requiere relleno y sólo usa E_K (también para descifrar).");

    private final String nombreLargo;
    private final String descripcion;

    Modo(String nombreLargo, String descripcion) {
        this.nombreLargo = nombreLargo;
        this.descripcion = descripcion;
    }

    public String nombreLargo() { return nombreLargo; }

    public String descripcion() { return descripcion; }

    public boolean usaIV() { return this != ECB; }

    public boolean usaRelleno() { return this != CFB; }

    @Override public String toString() { return name(); }
}
