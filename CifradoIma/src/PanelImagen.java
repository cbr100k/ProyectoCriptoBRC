import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.Graphics;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.util.function.BiConsumer;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingConstants;

/** Muestra una imagen escalada (sin suavizar, para que se vean los bloques de ECB) y reporta el píxel bajo el ratón. */
public class PanelImagen extends JPanel {

    private final JLabel titulo;
    private final Lienzo lienzo = new Lienzo();
    private BufferedImage imagen;
    private String mensajeVacio;
    private BiConsumer<Integer, Integer> alMoverRaton;

    public PanelImagen(String textoTitulo, String mensajeVacio) {
        super(new BorderLayout());
        this.mensajeVacio = mensajeVacio;
        titulo = new JLabel(textoTitulo, SwingConstants.CENTER);
        titulo.setFont(titulo.getFont().deriveFont(Font.BOLD, 13f));
        titulo.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        add(titulo, BorderLayout.NORTH);
        add(lienzo, BorderLayout.CENTER);
        setBorder(BorderFactory.createLineBorder(new Color(0xC8CDD3)));
        setPreferredSize(new Dimension(320, 260));

        MouseAdapter raton = new MouseAdapter() {
            @Override public void mouseMoved(MouseEvent e) {
                if (imagen == null || alMoverRaton == null) return;
                int[] p = lienzo.aCoordenadaImagen(e.getX(), e.getY());
                if (p != null) alMoverRaton.accept(p[0], p[1]);
            }
        };
        lienzo.addMouseMotionListener(raton);
    }

    public void setImagen(BufferedImage img) {
        this.imagen = img;
        lienzo.repaint();
    }

    public BufferedImage getImagen() { return imagen; }

    public void setTitulo(String t) { titulo.setText(t); }

    public void setMensajeVacio(String m) { this.mensajeVacio = m; lienzo.repaint(); }

    public void setAlMoverRaton(BiConsumer<Integer, Integer> c) { this.alMoverRaton = c; }

    private class Lienzo extends JPanel {
        private int dx, dy, dw, dh;

        Lienzo() { setBackground(new Color(0x2B2F36)); }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            if (imagen == null) {
                g2.setColor(new Color(0x9AA3AE));
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                String m = mensajeVacio == null ? "" : mensajeVacio;
                int w = g2.getFontMetrics().stringWidth(m);
                g2.drawString(m, (getWidth() - w) / 2, getHeight() / 2);
                g2.dispose();
                return;
            }
            double escala = Math.min((getWidth() - 8.0) / imagen.getWidth(), (getHeight() - 8.0) / imagen.getHeight());
            if (escala <= 0) { g2.dispose(); return; }
            dw = Math.max(1, (int) (imagen.getWidth() * escala));
            dh = Math.max(1, (int) (imagen.getHeight() * escala));
            dx = (getWidth() - dw) / 2;
            dy = (getHeight() - dh) / 2;
            g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION,
                    escala >= 1 ? RenderingHints.VALUE_INTERPOLATION_NEAREST_NEIGHBOR
                            : RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            g2.drawImage(imagen, dx, dy, dw, dh, null);
            g2.dispose();
        }

        int[] aCoordenadaImagen(int mx, int my) {
            if (imagen == null || dw == 0 || dh == 0) return null;
            if (mx < dx || my < dy || mx >= dx + dw || my >= dy + dh) return null;
            int x = (int) ((mx - dx) * (long) imagen.getWidth() / dw);
            int y = (int) ((my - dy) * (long) imagen.getHeight() / dh);
            return new int[]{Math.min(x, imagen.getWidth() - 1), Math.min(y, imagen.getHeight() - 1)};
        }
    }
}
