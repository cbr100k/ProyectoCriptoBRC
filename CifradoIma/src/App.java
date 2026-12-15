import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.concurrent.ExecutionException;
import java.util.function.IntConsumer;
import javax.imageio.ImageIO;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.border.TitledBorder;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableModel;

/**
 * Ventana principal con los módulos: carga de archivo, configuración, llaves, cifrado/descifrado y validación.
 * Las operaciones pesadas corren en un SwingWorker para no congelar la interfaz.
 */
public class App extends JFrame {

    public static void main(String[] args) {
        if (Runtime.version().feature() < 21) {
            System.err.println("Se requiere Java 21 o superior; versión actual: " + Runtime.version());
            System.exit(1);
        }
        SwingUtilities.invokeLater(() -> {
            try {
                for (UIManager.LookAndFeelInfo info : UIManager.getInstalledLookAndFeels()) {
                    if ("Nimbus".equals(info.getName())) {
                        UIManager.setLookAndFeel(info.getClassName());
                        break;
                    }
                }
            } catch (Exception ignorada) {
            }
            App v = new App();
            v.setVisible(true);
            if (args.length > 0) v.cargarImagen(new java.io.File(args[0]));
        });
    }

    private static final Color VERDE = new Color(0x1E7F3B);
    private static final Color ROJO = new Color(0xB3261E);
    private static final Font MONO = new Font(Font.MONOSPACED, Font.PLAIN, 12);

    private Imagen.InfoImagen original;
    private byte[] secuenciaRGBOriginal;
    private ArchivoCifrado contenedor;
    private byte[] bytesRecuperados;
    private BufferedImage imagenRecuperada;
    private boolean ajustandoControles = false;
    private File ultimoDirectorio = new File(System.getProperty("user.home"));

    private final JButton btnCargar = new JButton("Seleccionar imagen…");
    private final DefaultTableModel modeloInfo = new DefaultTableModel(new Object[]{"Propiedad", "Valor"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final JButton btnTablaRGB = new JButton("Ver componentes RGB…");
    private final JLabel lblPixel = new JLabel("Pase el ratón sobre una imagen para ver el RGB de cada píxel");

    private final JComboBox<Algoritmo> cbAlgoritmo = new JComboBox<>(Algoritmo.values());
    private final JComboBox<Modo> cbModo = new JComboBox<>(Modo.values());
    private final JComboBox<Integer> cbParametro = new JComboBox<>();
    private final JLabel lblParametro = new JLabel();
    private final JComboBox<ArchivoCifrado.Origen> cbOrigen = new JComboBox<>(ArchivoCifrado.Origen.values());
    private final JTextArea txtDescripcion = areaInformativa(4);

    private final JTextArea txtLlave = new JTextArea(6, 28);
    private final JLabel lblFormatoLlave = new JLabel();
    private final JButton btnGenerarLlave = new JButton("Generar llave");
    private final JButton btnValidarLlave = new JButton("Validar llave");
    private final JButton btnGuardarLlave = new JButton("Guardar…");
    private final JButton btnCargarLlave = new JButton("Cargar…");
    private final JTextField txtIV = new JTextField(28);
    private final JButton btnGenerarIV = new JButton("Generar IV");

    private final JButton btnCifrar = new JButton("Cifrar");
    private final JButton btnExportar = new JButton("Exportar datos cifrados (.cimg)…");
    private final JButton btnAbrirCifrado = new JButton("Abrir datos cifrados…");
    private final JButton btnDescifrar = new JButton("Descifrar");
    private final JButton btnGuardarRecuperada = new JButton("Guardar imagen recuperada…");

    private final JTextField txtHashOriginal = campoSoloLectura();
    private final JTextField txtHashRecuperada = campoSoloLectura();
    private final JLabel lblResultado = new JLabel("—");
    private final JLabel lblDiferencias = new JLabel(" ");

    private final PanelImagen pnlOriginal = new PanelImagen("Imagen original", "Cargue una imagen");
    private final PanelImagen pnlCifrada = new PanelImagen("Datos cifrados (vista)", "Aún no se ha cifrado");
    private final PanelImagen pnlRecuperada = new PanelImagen("Imagen recuperada", "Aún no se ha descifrado");
    private final PanelImagen pnlDiferencias = new PanelImagen("Diferencias |original − recuperada| ×8", "Sin comparación");

    private final JTextArea txtBitacora = new JTextArea(7, 80);
    private final JProgressBar barra = new JProgressBar(0, 100);

    public App() {
        super("Cifrado de imágenes — Hill · DES · AES · RSA  |  Criptografía, ESCOM-IPN");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        construirInterfaz();
        conectarEventos();
        alCambiarAlgoritmo(true);
        actualizarHabilitados();
        setSize(1360, 860);
        setMinimumSize(new Dimension(1100, 700));
        setLocationRelativeTo(null);
        registrar("Aplicación iniciada. Java " + Runtime.version());
    }

    private void construirInterfaz() {
        JPanel izquierda = new JPanel();
        izquierda.setLayout(new BoxLayout(izquierda, BoxLayout.Y_AXIS));
        izquierda.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        izquierda.add(moduloCarga());
        izquierda.add(Box.createVerticalStrut(6));
        izquierda.add(moduloConfiguracion());
        izquierda.add(Box.createVerticalStrut(6));
        izquierda.add(moduloLlaves());
        izquierda.add(Box.createVerticalStrut(6));
        izquierda.add(moduloOperaciones());
        izquierda.add(Box.createVerticalStrut(6));
        izquierda.add(moduloValidacion());
        izquierda.add(Box.createVerticalGlue());
        JScrollPane scrollIzq = new JScrollPane(izquierda);
        scrollIzq.getVerticalScrollBar().setUnitIncrement(16);
        scrollIzq.setMinimumSize(new Dimension(440, 300));

        JPanel imagenes = new JPanel(new GridLayout(2, 2, 6, 6));
        imagenes.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        imagenes.add(pnlOriginal);
        imagenes.add(pnlCifrada);
        imagenes.add(pnlRecuperada);
        imagenes.add(pnlDiferencias);

        txtBitacora.setEditable(false);
        txtBitacora.setFont(MONO);
        JPanel abajo = new JPanel(new BorderLayout(4, 4));
        abajo.setBorder(BorderFactory.createEmptyBorder(0, 6, 6, 6));
        abajo.add(new JScrollPane(txtBitacora), BorderLayout.CENTER);
        JPanel estado = new JPanel(new BorderLayout(8, 0));
        barra.setStringPainted(true);
        barra.setString("Listo");
        estado.add(lblPixel, BorderLayout.CENTER);
        estado.add(barra, BorderLayout.EAST);
        barra.setPreferredSize(new Dimension(260, 22));
        abajo.add(estado, BorderLayout.SOUTH);

        JSplitPane derecha = new JSplitPane(JSplitPane.VERTICAL_SPLIT, imagenes, abajo);
        derecha.setResizeWeight(0.78);
        JSplitPane principal = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, scrollIzq, derecha);
        principal.setDividerLocation(520);
        add(principal, BorderLayout.CENTER);

        pnlOriginal.setAlMoverRaton((x, y) -> mostrarPixel("Original", pnlOriginal.getImagen(), x, y));
        pnlCifrada.setAlMoverRaton((x, y) -> mostrarPixel("Cifrada", pnlCifrada.getImagen(), x, y));
        pnlRecuperada.setAlMoverRaton((x, y) -> mostrarPixel("Recuperada", pnlRecuperada.getImagen(), x, y));
        pnlDiferencias.setAlMoverRaton((x, y) -> mostrarPixel("Diferencia", pnlDiferencias.getImagen(), x, y));
    }

    private JPanel moduloCarga() {
        JPanel p = seccion("1. Carga de archivo");
        JTable tabla = new JTable(modeloInfo);
        tabla.setFont(MONO);
        tabla.setRowHeight(19);
        tabla.getColumnModel().getColumn(0).setPreferredWidth(110);
        tabla.getColumnModel().getColumn(1).setPreferredWidth(290);
        JScrollPane sp = new JScrollPane(tabla);
        sp.setPreferredSize(new Dimension(400, 158));
        agregarFila(p, 0, null, filaBotones(btnCargar, btnTablaRGB));
        agregarFila(p, 1, null, sp);
        return p;
    }

    private JPanel moduloConfiguracion() {
        JPanel p = seccion("2. Configuración");
        agregarFila(p, 0, new JLabel("Algoritmo:"), cbAlgoritmo);
        agregarFila(p, 1, new JLabel("Modo de operación:"), cbModo);
        agregarFila(p, 2, lblParametro, cbParametro);
        agregarFila(p, 3, new JLabel("Datos a cifrar:"), cbOrigen);
        agregarFila(p, 4, null, new JScrollPane(txtDescripcion));
        cbOrigen.setToolTipText("<html><b>Píxeles RGB:</b> se cifran los bytes R,G,B de cada píxel; el criptograma se puede ver como imagen.<br>"
                + "<b>Archivo completo:</b> se cifran todos los bytes del archivo; el archivo recuperado es idéntico byte a byte.</html>");
        return p;
    }

    private JPanel moduloLlaves() {
        JPanel p = seccion("3. Generación de llaves");
        txtLlave.setFont(MONO);
        txtLlave.setLineWrap(true);
        JScrollPane sp = new JScrollPane(txtLlave);
        sp.setPreferredSize(new Dimension(400, 120));
        lblFormatoLlave.setFont(lblFormatoLlave.getFont().deriveFont(Font.ITALIC, 11f));
        txtIV.setFont(MONO);
        agregarFila(p, 0, null, lblFormatoLlave);
        agregarFila(p, 1, null, sp);
        agregarFila(p, 2, null, filaBotones(btnGenerarLlave, btnValidarLlave, btnGuardarLlave, btnCargarLlave));
        agregarFila(p, 3, new JLabel("IV (hex):"), txtIV);
        agregarFila(p, 4, null, filaBotones(btnGenerarIV));
        return p;
    }

    private JPanel moduloOperaciones() {
        JPanel p = seccion("4. Cifrado y descifrado");
        btnCifrar.setFont(btnCifrar.getFont().deriveFont(Font.BOLD));
        btnDescifrar.setFont(btnDescifrar.getFont().deriveFont(Font.BOLD));
        agregarFila(p, 0, null, filaBotones(btnCifrar, btnExportar));
        agregarFila(p, 1, null, filaBotones(btnAbrirCifrado, btnDescifrar));
        agregarFila(p, 2, null, filaBotones(btnGuardarRecuperada));
        return p;
    }

    private JPanel moduloValidacion() {
        JPanel p = seccion("5. Validación SHA-256");
        lblResultado.setFont(lblResultado.getFont().deriveFont(Font.BOLD, 14f));
        agregarFila(p, 0, new JLabel("Original:"), txtHashOriginal);
        agregarFila(p, 1, new JLabel("Recuperada:"), txtHashRecuperada);
        agregarFila(p, 2, new JLabel("Resultado:"), lblResultado);
        agregarFila(p, 3, null, lblDiferencias);
        return p;
    }

    private void conectarEventos() {
        btnCargar.addActionListener(e -> cargarImagen());
        btnTablaRGB.addActionListener(e -> {
            if (original != null)
                new TablaRGB(this, original.imagen(), original.archivo().getName()).setVisible(true);
        });
        cbAlgoritmo.addActionListener(e -> { if (!ajustandoControles) alCambiarAlgoritmo(true); });
        cbParametro.addActionListener(e -> { if (!ajustandoControles) alCambiarParametro(); });
        cbModo.addActionListener(e -> { if (!ajustandoControles) { actualizarDescripcion(); actualizarHabilitados(); } });
        btnGenerarLlave.addActionListener(e -> generarLlave());
        btnValidarLlave.addActionListener(e -> validarLlave(true));
        btnGuardarLlave.addActionListener(e -> guardarLlave());
        btnCargarLlave.addActionListener(e -> cargarLlave());
        btnGenerarIV.addActionListener(e -> generarIV());
        btnCifrar.addActionListener(e -> cifrar());
        btnExportar.addActionListener(e -> exportarCifrado());
        btnAbrirCifrado.addActionListener(e -> abrirCifrado());
        btnDescifrar.addActionListener(e -> descifrar());
        btnGuardarRecuperada.addActionListener(e -> guardarRecuperada());
    }

    private Algoritmo algoritmo() { return (Algoritmo) cbAlgoritmo.getSelectedItem(); }

    private Modo modo() { return (Modo) cbModo.getSelectedItem(); }

    private int parametro() {
        Integer v = (Integer) cbParametro.getSelectedItem();
        return v == null ? algoritmo().porDefecto() : v;
    }

    private ArchivoCifrado.Origen origen() { return (ArchivoCifrado.Origen) cbOrigen.getSelectedItem(); }

    /** Recarga las opciones del parámetro y, si lo pidió el usuario, limpia llave e IV. */
    private void alCambiarAlgoritmo(boolean limpiar) {
        Algoritmo a = algoritmo();
        ajustandoControles = true;
        cbParametro.removeAllItems();
        for (int op : a.opciones()) cbParametro.addItem(op);
        cbParametro.setSelectedItem(a.porDefecto());
        ajustandoControles = false;
        lblParametro.setText(a.nombreParametro() + ":");
        if (limpiar) {
            txtLlave.setText("");
            txtIV.setText("");
        }
        actualizarFormatoLlave();
        actualizarDescripcion();
        actualizarHabilitados();
    }

    private void alCambiarParametro() {
        txtLlave.setText("");
        txtIV.setText("");
        actualizarFormatoLlave();
        actualizarDescripcion();
    }

    private void actualizarFormatoLlave() {
        Algoritmo a = algoritmo();
        int p = parametro();
        lblFormatoLlave.setText(switch (a) {
            case HILL -> "Matriz " + p + "×" + p + " en decimal (0–255), una fila por línea; det impar.";
            case DES -> "16 dígitos hexadecimales (64 bits, 56 efectivos).";
            case AES -> (p / 4) + " dígitos hexadecimales (" + p + " bits).";
            case RSA -> "Líneas n=, e=, d=, p=, q= (decimal). Para cifrar basta n y e.";
        });
    }

    private void actualizarDescripcion() {
        Algoritmo a = algoritmo();
        StringBuilder sb = new StringBuilder(a.descripcion());
        if (a.usaModos()) {
            sb.append("\n\n").append(modo().nombreLargo()).append(": ").append(modo().descripcion());
            sb.append("\nTamaño de bloque: ").append(a.tamanoBloque(parametro())).append(" bytes.");
        } else {
            sb.append("\n\nRSA no usa modos de operación: la imagen se corta en bloques de k−11 bytes y cada uno se cifra "
                    + "por separado. El relleno PKCS#1 es aleatorio, así que bloques iguales NO dan criptogramas iguales.");
        }
        txtDescripcion.setText(sb.toString());
        txtDescripcion.setCaretPosition(0);
    }

    private void actualizarHabilitados() {
        boolean modos = algoritmo().usaModos();
        cbModo.setEnabled(modos);
        boolean iv = modos && modo().usaIV();
        txtIV.setEnabled(iv);
        btnGenerarIV.setEnabled(iv);
        btnTablaRGB.setEnabled(original != null);
        btnCifrar.setEnabled(original != null);
        btnExportar.setEnabled(contenedor != null);
        btnDescifrar.setEnabled(contenedor != null);
        btnGuardarRecuperada.setEnabled(bytesRecuperados != null);
    }

    private void cargarImagen() {
        JFileChooser fc = selector("Imágenes (BMP, PNG, JPG, JPEG)", "bmp", "png", "jpg", "jpeg");
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        cargarImagen(fc.getSelectedFile());
    }

    /** Carga una imagen del sistema de archivos (también se usa si se pasa la ruta como argumento). */
    public void cargarImagen(File f) {
        ultimoDirectorio = f.getAbsoluteFile().getParentFile();
        try {
            original = Imagen.leer(f);
            secuenciaRGBOriginal = Imagen.aBytesRGB(original.imagen());
            pnlOriginal.setImagen(original.imagen());
            pnlOriginal.setTitulo("Imagen original — " + f.getName());
            mostrarInfo();
            limpiarResultados(true);
            registrar("Imagen cargada: " + f.getAbsolutePath());
            registrar(String.format("  %s, %d×%d px, %,d bytes en disco, secuencia RGB de %,d bytes",
                    original.formato(), original.ancho(), original.alto(), original.tamanoBytes(),
                    secuenciaRGBOriginal.length));
            if (original.imagen().getColorModel().hasAlpha())
                registrar("  ⚠ La imagen tiene canal alfa: en modo 'Píxeles RGB' la transparencia no se cifra.");
            int[] p0 = Imagen.rgb(original.imagen(), 0, 0);
            registrar(String.format("  Píxel (0,0): R=%d G=%d B=%d → primeros bytes de la secuencia: %s",
                    p0[0], p0[1], p0[2], Util.aHexAgrupado(Arrays.copyOf(secuenciaRGBOriginal,
                            Math.min(12, secuenciaRGBOriginal.length)))));
        } catch (IOException ex) {
            error("No se pudo leer la imagen", ex);
        }
        actualizarHabilitados();
    }

    private void mostrarInfo() {
        modeloInfo.setRowCount(0);
        modeloInfo.addRow(new Object[]{"Archivo", original.archivo().getName()});
        modeloInfo.addRow(new Object[]{"Formato", original.formato()});
        modeloInfo.addRow(new Object[]{"Dimensiones", original.ancho() + " × " + original.alto() + " px"});
        modeloInfo.addRow(new Object[]{"Píxeles", String.format("%,d", original.pixeles())});
        modeloInfo.addRow(new Object[]{"Tamaño archivo", String.format("%,d bytes", original.tamanoBytes())});
        modeloInfo.addRow(new Object[]{"Secuencia RGB", String.format("%,d bytes (3 × píxeles)", secuenciaRGBOriginal.length)});
        modeloInfo.addRow(new Object[]{"SHA-256 archivo", Util.sha256Hex(original.bytesArchivo())});
        modeloInfo.addRow(new Object[]{"SHA-256 RGB", Util.sha256Hex(secuenciaRGBOriginal)});
    }

    private void mostrarPixel(String cual, BufferedImage img, int x, int y) {
        if (img == null) return;
        int[] c = Imagen.rgb(img, x, y);
        long indice = (long) y * img.getWidth() + x;
        lblPixel.setText(String.format("%s (%d, %d): R=%3d  G=%3d  B=%3d  #%02X%02X%02X   |  bytes %,d–%,d de la secuencia",
                cual, x, y, c[0], c[1], c[2], c[0], c[1], c[2], 3 * indice, 3 * indice + 2));
    }

    private void generarLlave() {
        Algoritmo a = algoritmo();
        int p = parametro();
        if (a == Algoritmo.RSA) {
            ejecutar("Generando llaves RSA-" + p + "…", prog -> Llaves.generarRSA(p), datos -> {
                txtLlave.setText(Llaves.formatearRSA(datos));
                txtLlave.setCaretPosition(0);
                registrar("Llaves RSA-" + p + " generadas con KeyPairGenerator: p y q primos, n = p·q, e = 65537, d = e⁻¹ mod λ(n)");
            });
            return;
        }
        switch (a) {
            case HILL -> {
                int[][] m = Llaves.generarHill(p);
                txtLlave.setText(Llaves.formatearHill(m));
                registrar("Matriz de Hill " + p + "×" + p + " generada; det mod 256 = "
                        + Hill.determinanteMod(m) + " (impar → invertible)");
            }
            case DES -> {
                txtLlave.setText(Util.aHex(Llaves.generarDES()));
                registrar("Llave DES generada con KeyGenerator (paridad impar, no débil ni semidébil)");
            }
            case AES -> {
                txtLlave.setText(Util.aHex(Llaves.generarAES(p)));
                registrar("Llave AES-" + p + " generada con KeyGenerator (SecureRandom)");
            }
            default -> { }
        }
        if (a.usaModos() && modo().usaIV()) generarIV();
    }

    private void generarIV() {
        Algoritmo a = algoritmo();
        if (!a.usaModos()) return;
        txtIV.setText(Util.aHex(Llaves.generarIV(a.tamanoBloque(parametro()))));
        registrar("IV aleatorio de " + a.tamanoBloque(parametro()) + " bytes generado");
    }

    /** Valida la llave capturada. Devuelve true si es utilizable. */
    private boolean validarLlave(boolean mostrarDialogo) {
        Algoritmo a = algoritmo();
        String texto = txtLlave.getText().trim();
        Llaves.Validacion v;
        try {
            if (texto.isEmpty()) throw new IllegalArgumentException("No hay llave: genérela o captúrela");
            v = switch (a) {
                case HILL -> Llaves.validarHill(Llaves.parsearHill(texto), parametro());
                case DES -> Llaves.validarDES(Util.desdeHex(texto));
                case AES -> Llaves.validarAES(Util.desdeHex(texto), parametro());
                case RSA -> Llaves.validarRSA(Llaves.parsearRSA(texto), parametro());
            };
        } catch (RuntimeException ex) {
            v = new Llaves.Validacion().error(ex.getMessage());
        }
        if (a.usaModos() && modo().usaIV()) {
            String iv = txtIV.getText().trim();
            int b = a.tamanoBloque(parametro());
            try {
                if (iv.isEmpty()) v.advertencia("No hay IV: se generará uno aleatorio al cifrar");
                else if (Util.desdeHex(iv).length != b) v.error("El IV debe medir " + b + " bytes (" + 2 * b + " dígitos hex)");
                else v.ok("IV de " + b + " bytes");
            } catch (IllegalArgumentException ex) {
                v.error("IV: " + ex.getMessage());
            }
        }
        if (mostrarDialogo || !v.esValida()) {
            registrar("Validación de llave " + a.name() + ":\n  " + v.toString().replace("\n", "\n  "));
            JTextArea t = areaInformativa(0);
            t.setFont(MONO);
            t.setText(v.toString());
            JScrollPane sp = new JScrollPane(t);
            sp.setPreferredSize(new Dimension(560, Math.min(360, 40 + 18 * v.mensajes().size() + 18 * (a == Algoritmo.HILL ? parametro() : 0))));
            JOptionPane.showMessageDialog(this, sp, v.esValida() ? "Llave válida" : "Llave NO válida",
                    v.esValida() ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.ERROR_MESSAGE);
        }
        return v.esValida();
    }

    private void guardarLlave() {
        if (txtLlave.getText().isBlank()) { aviso("No hay llave que guardar"); return; }
        JFileChooser fc = selector("Archivos de llave (*.key)", "key");
        fc.setSelectedFile(new File(ultimoDirectorio, "llave_" + algoritmo().name().toLowerCase() + ".key"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File f = conExtension(fc.getSelectedFile(), "key");
        String contenido = "#ALGORITMO=" + algoritmo().name() + ";PARAMETRO=" + parametro() + "\n" + txtLlave.getText().trim() + "\n";
        try {
            Files.writeString(f.toPath(), contenido, StandardCharsets.UTF_8);
            registrar("Llave guardada en " + f.getAbsolutePath() + " (¡manténgala en secreto!)");
        } catch (IOException ex) {
            error("No se pudo guardar la llave", ex);
        }
    }

    private void cargarLlave() {
        JFileChooser fc = selector("Archivos de llave (*.key)", "key");
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            String contenido = Files.readString(fc.getSelectedFile().toPath(), StandardCharsets.UTF_8);
            String[] lineas = contenido.split("\\R", 2);
            if (lineas[0].startsWith("#ALGORITMO=")) {
                String[] partes = lineas[0].substring(1).split(";");
                Algoritmo a = Algoritmo.valueOf(partes[0].split("=")[1].trim());
                int p = Integer.parseInt(partes[1].split("=")[1].trim());
                seleccionarSinEventos(a, p, null, null);
                contenido = lineas.length > 1 ? lineas[1] : "";
            }
            txtLlave.setText(contenido.trim() + "\n");
            txtLlave.setCaretPosition(0);
            registrar("Llave cargada desde " + fc.getSelectedFile().getName());
        } catch (Exception ex) {
            error("No se pudo cargar la llave", ex);
        }
    }

    private void cifrar() {
        if (original == null) { aviso("Primero cargue una imagen"); return; }
        Algoritmo a = algoritmo();
        Modo m = a.usaModos() ? modo() : null;
        int p = parametro();
        ArchivoCifrado.Origen o = origen();
        if (txtLlave.getText().isBlank()) generarLlave();
        if (a == Algoritmo.RSA && txtLlave.getText().isBlank()) return; // la generación RSA es asíncrona
        if (m != null && m.usaIV() && txtIV.getText().isBlank()) generarIV();
        if (!validarLlave(false)) return;

        String llave = txtLlave.getText();
        byte[] iv = (m != null && m.usaIV()) ? Util.desdeHex(txtIV.getText()) : null;
        byte[] datos = o == ArchivoCifrado.Origen.PIXELES ? secuenciaRGBOriginal : original.bytesArchivo();
        Imagen.InfoImagen info = original;
        String etiqueta = a.name() + (m != null ? "-" + m : "") + " (" + p + ")";

        ejecutar("Cifrando con " + etiqueta + "…", prog -> {
            long t0 = System.nanoTime();
            byte[] c = MotorCifrado.cifrar(a, m, llave, iv, datos, prog);
            long ms = (System.nanoTime() - t0) / 1_000_000;
            ArchivoCifrado cont = new ArchivoCifrado(a, m, o, p, info.ancho(), info.alto(),
                    info.archivo().getName(), info.formato(), datos.length, Util.sha256(datos), iv, c);
            BufferedImage vista = o == ArchivoCifrado.Origen.PIXELES
                    ? Imagen.desdeBytesRGB(c, info.ancho(), info.alto())
                    : Imagen.visualizarComoCuadrado(c);
            return new Object[]{cont, vista, ms};
        }, r -> {
            contenedor = (ArchivoCifrado) r[0];
            pnlCifrada.setImagen((BufferedImage) r[1]);
            pnlCifrada.setTitulo("Datos cifrados — " + etiqueta + (o == ArchivoCifrado.Origen.ARCHIVO ? " (bytes del archivo)" : ""));
            limpiarResultados(false);
            txtHashOriginal.setText(Util.aHex(contenedor.sha256Original()));
            registrar(String.format("Cifrado %s terminado en %d ms: %,d bytes → %,d bytes cifrados%s",
                    etiqueta, (Long) r[2], datos.length, contenedor.cifrado().length,
                    iv != null ? ", IV = " + Util.aHex(iv) : ""));
            if (contenedor.cifrado().length > datos.length)
                registrar(String.format("  Expansión de %,d bytes (%s)", contenedor.cifrado().length - datos.length,
                        a == Algoritmo.RSA ? "cada bloque de k−11 bytes produce k bytes" : "relleno PKCS#5/PKCS#7"));
            if (m != null && a != Algoritmo.RSA)
                registrar("  Implementación: " + (a == Algoritmo.HILL ? "propia (Hill + modos propios)"
                        : "javax.crypto.Cipher \"" + MotorCifrado.transformacion(a, m, true) + "\""));
            else if (a == Algoritmo.RSA)
                registrar("  Implementación: javax.crypto.Cipher \"" + MotorCifrado.TRANSFORMACION_RSA + "\", por bloques");
            if (m == Modo.ECB)
                registrar("  Observe la vista cifrada: bloques iguales → criptogramas iguales; los contornos pueden seguir visibles.");
            actualizarHabilitados();
        });
    }

    private void exportarCifrado() {
        if (contenedor == null) return;
        JFileChooser fc = selector("Datos cifrados (*.cimg)", "cimg");
        String base = quitarExtension(contenedor.nombreOriginal());
        fc.setSelectedFile(new File(ultimoDirectorio, base + "_" + contenedor.algoritmo().name()
                + (contenedor.modo() != null ? "_" + contenedor.modo() : "") + ".cimg"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File f = conExtension(fc.getSelectedFile(), "cimg");
        try {
            contenedor.escribir(f);
            registrar(String.format("Datos cifrados exportados: %s (%,d bytes). La llave NO se guarda en el archivo.",
                    f.getAbsolutePath(), f.length()));
        } catch (IOException ex) {
            error("No se pudieron exportar los datos cifrados", ex);
        }
    }

    private void abrirCifrado() {
        JFileChooser fc = selector("Datos cifrados (*.cimg)", "cimg");
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            ArchivoCifrado c = ArchivoCifrado.leer(fc.getSelectedFile());
            contenedor = c;
            seleccionarSinEventos(c.algoritmo(), c.parametro(), c.modo(), c.origen());
            txtIV.setText(c.iv() == null ? "" : Util.aHex(c.iv()));
            pnlCifrada.setImagen(c.origen() == ArchivoCifrado.Origen.PIXELES
                    ? Imagen.desdeBytesRGB(c.cifrado(), c.ancho(), c.alto())
                    : Imagen.visualizarComoCuadrado(c.cifrado()));
            pnlCifrada.setTitulo("Datos cifrados — " + fc.getSelectedFile().getName());
            limpiarResultados(false);
            txtHashOriginal.setText(Util.aHex(c.sha256Original()));
            registrar("Abierto " + fc.getSelectedFile().getName() + ": " + c.algoritmo().name()
                    + (c.modo() != null ? "-" + c.modo() : "") + ", parámetro " + c.parametro() + ", " + c.origen()
                    + ", original " + c.nombreOriginal() + " (" + c.ancho() + "×" + c.alto() + ")");
            registrar("  Capture o cargue la llave correspondiente y presione «Descifrar».");
        } catch (IOException ex) {
            error("No se pudo abrir el archivo cifrado", ex);
        }
        actualizarHabilitados();
    }

    private void descifrar() {
        if (contenedor == null) { aviso("Primero cifre una imagen o abra un archivo .cimg"); return; }
        ArchivoCifrado c = contenedor;
        // Se usa la configuración guardada en el archivo cifrado
        if (algoritmo() != c.algoritmo() || parametro() != c.parametro() || (c.modo() != null && modo() != c.modo())) {
            seleccionarSinEventos(c.algoritmo(), c.parametro(), c.modo(), c.origen());
            registrar("Configuración ajustada a la del archivo cifrado: " + c.algoritmo().name()
                    + (c.modo() != null ? "-" + c.modo() : ""));
        }
        if (txtLlave.getText().isBlank()) { aviso("Capture o cargue la llave para descifrar"); return; }
        if (c.algoritmo() == Algoritmo.RSA) {
            try {
                if (!Llaves.parsearRSA(txtLlave.getText()).tienePrivada()) {
                    aviso("Para descifrar con RSA se necesita la llave privada (d).");
                    return;
                }
            } catch (RuntimeException ex) {
                error("Llave RSA inválida", ex);
                return;
            }
        }
        String llave = txtLlave.getText();
        String etiqueta = c.algoritmo().name() + (c.modo() != null ? "-" + c.modo() : "");

        ejecutar("Descifrando con " + etiqueta + "…", prog -> {
            long t0 = System.nanoTime();
            MotorCifrado.Resultado r = MotorCifrado.descifrar(c.algoritmo(), c.modo(), llave, c.iv(),
                    c.cifrado(), c.longitudOriginal(), prog);
            long ms = (System.nanoTime() - t0) / 1_000_000;
            BufferedImage img = null;
            String problema = null;
            if (c.origen() == ArchivoCifrado.Origen.PIXELES) {
                img = Imagen.desdeBytesRGB(r.datos(), c.ancho(), c.alto());
            } else {
                try {
                    img = Imagen.desdeBytesArchivo(new File(c.nombreOriginal()), r.datos()).imagen();
                } catch (IOException ex) {
                    problema = ex.getMessage();
                }
            }
            return new Object[]{r, img, ms, problema};
        }, res -> {
            MotorCifrado.Resultado r = (MotorCifrado.Resultado) res[0];
            bytesRecuperados = r.datos();
            imagenRecuperada = (BufferedImage) res[1];
            pnlRecuperada.setImagen(imagenRecuperada);
            pnlRecuperada.setMensajeVacio(res[3] != null ? "Los bytes descifrados no forman una imagen válida" : "Aún no se ha descifrado");
            registrar(String.format("Descifrado %s terminado en %d ms: %,d bytes recuperados", etiqueta, (Long) res[2],
                    bytesRecuperados.length));
            if (!r.integro())
                registrar("  ⚠ Relleno inválido: casi seguro la llave o el IV no son los correctos (se muestra el resultado sin quitar relleno).");
            if (res[3] != null) registrar("  ⚠ " + res[3]);
            validarHashes();
            actualizarHabilitados();
        });
    }

    /** Compara SHA-256(original) con SHA-256(recuperada) y genera el mapa de diferencias. */
    private void validarHashes() {
        String h1 = Util.aHex(contenedor.sha256Original());
        String h2 = Util.sha256Hex(bytesRecuperados);
        txtHashOriginal.setText(h1);
        txtHashRecuperada.setText(h2);
        txtHashOriginal.setCaretPosition(0);
        txtHashRecuperada.setCaretPosition(0);
        String sobre = contenedor.origen() == ArchivoCifrado.Origen.PIXELES ? "secuencia RGB" : "archivo completo";
        if (h1.equals(h2)) {
            lblResultado.setText("✔ COINCIDEN — imagen recuperada íntegramente");
            lblResultado.setForeground(VERDE);
            registrar("  SHA-256 (" + sobre + ") original = recuperada = " + h1);
        } else {
            lblResultado.setText("✘ NO coinciden — la imagen no se recuperó");
            lblResultado.setForeground(ROJO);
            registrar("  SHA-256 original   = " + h1 + "\n  SHA-256 recuperada = " + h2);
        }
        if (original != null && imagenRecuperada != null
                && original.ancho() == imagenRecuperada.getWidth() && original.alto() == imagenRecuperada.getHeight()) {
            Imagen.Diferencias d = Imagen.comparar(original.imagen(), imagenRecuperada);
            pnlDiferencias.setImagen(d.mapa());
            lblDiferencias.setText(String.format("Píxeles distintos: %,d de %,d (%.4f%%); diferencia máx. por canal: %d",
                    d.pixelesDistintos(), d.total(), 100.0 * d.pixelesDistintos() / d.total(), d.diferenciaMaxima()));
            registrar("  " + lblDiferencias.getText() + (d.pixelesDistintos() == 0 ? " → mapa completamente negro" : ""));
        } else {
            pnlDiferencias.setImagen(null);
            lblDiferencias.setText("Cargue la imagen original del mismo tamaño para ver el mapa de diferencias");
        }
    }

    private void guardarRecuperada() {
        if (bytesRecuperados == null) return;
        String base = quitarExtension(contenedor.nombreOriginal()) + "_recuperada";
        try {
            if (contenedor.origen() == ArchivoCifrado.Origen.ARCHIVO) {
                String ext = Imagen.extension(contenedor.nombreOriginal());
                JFileChooser fc = selector("Imagen ." + ext, ext);
                fc.setSelectedFile(new File(ultimoDirectorio, base + "." + ext));
                if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
                File f = conExtension(fc.getSelectedFile(), ext);
                Files.write(f.toPath(), bytesRecuperados);
                registrar("Imagen recuperada guardada (byte a byte): " + f.getAbsolutePath());
                registrar("  SHA-256 del archivo guardado = " + Util.sha256Hex(Files.readAllBytes(f.toPath())));
            } else {
                if (imagenRecuperada == null) return;
                JFileChooser fc = selector("Imagen sin pérdida (PNG, BMP)", "png", "bmp");
                fc.setSelectedFile(new File(ultimoDirectorio, base + ".png"));
                if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
                File f = fc.getSelectedFile();
                String ext = Imagen.extension(f.getName());
                if (ext.equals("jpg") || ext.equals("jpeg")) {
                    int r = JOptionPane.showConfirmDialog(this, "JPEG es un formato con pérdida: al guardarlo los píxeles cambian\n"
                            + "y el SHA-256 ya NO coincidirá. ¿Guardar de todos modos?", "Formato con pérdida",
                            JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
                    if (r != JOptionPane.YES_OPTION) return;
                } else if (!ext.equals("bmp") && !ext.equals("png")) {
                    f = conExtension(f, "png");
                }
                Imagen.guardar(imagenRecuperada, f);
                // Verificación: se vuelve a leer el archivo guardado y se recalcula el hash de sus píxeles
                BufferedImage releida = ImageIO.read(f);
                String h = Util.sha256Hex(Imagen.aBytesRGB(releida));
                registrar("Imagen recuperada guardada: " + f.getAbsolutePath());
                registrar("  SHA-256 (RGB) al releer el archivo = " + h
                        + (h.equals(Util.aHex(contenedor.sha256Original())) ? "  ✔ coincide con el original" : "  ✘ difiere"));
            }
        } catch (IOException ex) {
            error("No se pudo guardar la imagen recuperada", ex);
        }
    }

    /** Tarea en segundo plano con barra de progreso; la entrada recibe un callback de avance 0–100. */
    private <T> void ejecutar(String mensaje, java.util.function.Function<IntConsumer, T> tarea,
                              java.util.function.Consumer<T> alTerminar) {
        habilitarTodo(false);
        barra.setValue(0);
        barra.setString(mensaje);
        registrar(mensaje);
        SwingWorker<T, Void> w = new SwingWorker<>() {
            @Override protected T doInBackground() {
                return tarea.apply(p -> setProgress(Math.max(0, Math.min(100, p))));
            }

            @Override protected void done() {
                habilitarTodo(true);
                barra.setValue(100);
                barra.setString("Listo");
                try {
                    alTerminar.accept(get());
                } catch (ExecutionException ex) {
                    error("La operación falló", ex.getCause());
                    barra.setValue(0);
                    barra.setString("Error");
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
                actualizarHabilitados();
            }
        };
        w.addPropertyChangeListener(ev -> {
            if ("progress".equals(ev.getPropertyName())) barra.setValue((Integer) ev.getNewValue());
        });
        w.execute();
    }

    private void habilitarTodo(boolean h) {
        for (JComponent c : new JComponent[]{btnCargar, btnTablaRGB, cbAlgoritmo, cbModo, cbParametro, cbOrigen,
                btnGenerarLlave, btnValidarLlave, btnGuardarLlave, btnCargarLlave, btnGenerarIV, btnCifrar,
                btnExportar, btnAbrirCifrado, btnDescifrar, btnGuardarRecuperada})
            c.setEnabled(h);
    }

    /** Selecciona algoritmo/parámetro/modo/origen sin disparar la limpieza de la llave. */
    private void seleccionarSinEventos(Algoritmo a, int parametro, Modo m, ArchivoCifrado.Origen o) {
        ajustandoControles = true;
        cbAlgoritmo.setSelectedItem(a);
        cbParametro.removeAllItems();
        for (int op : a.opciones()) cbParametro.addItem(op);
        cbParametro.setSelectedItem(parametro);
        if (m != null) cbModo.setSelectedItem(m);
        if (o != null) cbOrigen.setSelectedItem(o);
        ajustandoControles = false;
        lblParametro.setText(a.nombreParametro() + ":");
        actualizarFormatoLlave();
        actualizarDescripcion();
        actualizarHabilitados();
    }

    private void limpiarResultados(boolean tambienCifrado) {
        if (tambienCifrado) {
            contenedor = null;
            pnlCifrada.setImagen(null);
            pnlCifrada.setTitulo("Datos cifrados (vista)");
        }
        bytesRecuperados = null;
        imagenRecuperada = null;
        pnlRecuperada.setImagen(null);
        pnlDiferencias.setImagen(null);
        txtHashOriginal.setText("");
        txtHashRecuperada.setText("");
        lblResultado.setText("—");
        lblResultado.setForeground(Color.DARK_GRAY);
        lblDiferencias.setText(" ");
    }

    private void registrar(String mensaje) {
        txtBitacora.append("[" + LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss")) + "] " + mensaje + "\n");
        txtBitacora.setCaretPosition(txtBitacora.getDocument().getLength());
    }

    private void aviso(String m) {
        JOptionPane.showMessageDialog(this, m, "Aviso", JOptionPane.WARNING_MESSAGE);
    }

    private void error(String titulo, Throwable ex) {
        String m = ex.getMessage() == null ? ex.toString() : ex.getMessage();
        registrar("✘ " + titulo + ": " + m);
        JOptionPane.showMessageDialog(this, titulo + ":\n" + m, "Error", JOptionPane.ERROR_MESSAGE);
    }

    private JFileChooser selector(String descripcion, String... extensiones) {
        JFileChooser fc = new JFileChooser(ultimoDirectorio);
        fc.setFileFilter(new FileNameExtensionFilter(descripcion, extensiones));
        return fc;
    }

    private static File conExtension(File f, String ext) {
        return f.getName().toLowerCase().endsWith("." + ext) ? f : new File(f.getParentFile(), f.getName() + "." + ext);
    }

    private static String quitarExtension(String nombre) {
        int p = nombre.lastIndexOf('.');
        return p < 0 ? nombre : nombre.substring(0, p);
    }

    private static JPanel seccion(String titulo) {
        JPanel p = new JPanel(new GridBagLayout());
        TitledBorder b = BorderFactory.createTitledBorder(titulo);
        b.setTitleFont(b.getTitleFont() == null ? new Font(Font.SANS_SERIF, Font.BOLD, 13)
                : b.getTitleFont().deriveFont(Font.BOLD, 13f));
        p.setBorder(BorderFactory.createCompoundBorder(b, BorderFactory.createEmptyBorder(2, 4, 4, 4)));
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        return p;
    }

    private static void agregarFila(JPanel p, int fila, JComponent etiqueta, JComponent control) {
        GridBagConstraints g = new GridBagConstraints();
        g.gridy = fila;
        g.insets = new Insets(2, 2, 2, 2);
        g.anchor = GridBagConstraints.WEST;
        if (etiqueta != null) {
            g.gridx = 0;
            p.add(etiqueta, g);
            g.gridx = 1;
            g.gridwidth = 1;
        } else {
            g.gridx = 0;
            g.gridwidth = 2;
        }
        g.fill = GridBagConstraints.HORIZONTAL;
        g.weightx = 1;
        p.add(control, g);
    }

    private static JPanel filaBotones(JButton... botones) {
        JPanel p = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 4, 0));
        for (JButton b : botones) p.add(b);
        return p;
    }

    private static JTextArea areaInformativa(int filas) {
        JTextArea t = new JTextArea(filas, 30);
        t.setEditable(false);
        t.setLineWrap(true);
        t.setWrapStyleWord(true);
        t.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        return t;
    }

    private static JTextField campoSoloLectura() {
        JTextField t = new JTextField(30);
        t.setEditable(false);
        t.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        return t;
    }

    /** Tabla con el RGB de todos los píxeles; cada fila se calcula al mostrarse, así aguanta imágenes grandes. */
    static class TablaRGB extends JDialog {

        TablaRGB(JFrame padre, BufferedImage img, String nombre) {
            super(padre, "Componentes RGB — " + nombre, false);
            int w = img.getWidth(), h = img.getHeight();
            long total = (long) w * h;

            AbstractTableModel modelo = new AbstractTableModel() {
                private final String[] columnas = {"# píxel", "x", "y", "R", "G", "B", "Hex", "Bytes en la secuencia"};

                @Override public int getRowCount() { return (int) Math.min(total, Integer.MAX_VALUE); }
                @Override public int getColumnCount() { return columnas.length; }
                @Override public String getColumnName(int c) { return columnas[c]; }

                @Override
                public Object getValueAt(int fila, int col) {
                    int x = fila % w, y = fila / w;
                    int p = img.getRGB(x, y);
                    int r = (p >>> 16) & 0xFF, g = (p >>> 8) & 0xFF, b = p & 0xFF;
                    return switch (col) {
                        case 0 -> fila;
                        case 1 -> x;
                        case 2 -> y;
                        case 3 -> r;
                        case 4 -> g;
                        case 5 -> b;
                        case 6 -> String.format("#%02X%02X%02X", r, g, b);
                        default -> (3L * fila) + " – " + (3L * fila + 2);
                    };
                }
            };

            JTable tabla = new JTable(modelo);
            tabla.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            tabla.setRowHeight(20);
            JScrollPane scroll = new JScrollPane(tabla);

            JPanel arriba = new JPanel(new FlowLayout(FlowLayout.LEFT));
            arriba.add(new JLabel(String.format("%d × %d = %,d píxeles  →  %,d bytes (3 por píxel)   |   Ir a  x:", w, h, total, total * 3)));
            JSpinner sx = new JSpinner(new SpinnerNumberModel(0, 0, w - 1, 1));
            JSpinner sy = new JSpinner(new SpinnerNumberModel(0, 0, h - 1, 1));
            arriba.add(sx);
            arriba.add(new JLabel("y:"));
            arriba.add(sy);
            JButton ir = new JButton("Ir");
            ir.addActionListener(e -> {
                int fila = (Integer) sy.getValue() * w + (Integer) sx.getValue();
                tabla.setRowSelectionInterval(fila, fila);
                Rectangle r = tabla.getCellRect(fila, 0, true);
                tabla.scrollRectToVisible(r);
            });
            arriba.add(ir);
            arriba.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));

            add(arriba, BorderLayout.NORTH);
            add(scroll, BorderLayout.CENTER);
            setSize(new Dimension(820, 520));
            setLocationRelativeTo(padre);
        }
    }
}
