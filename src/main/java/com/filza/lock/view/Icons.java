package com.filza.lock.view;

import javafx.scene.Node;
import javafx.scene.paint.Color;
import javafx.scene.shape.SVGPath;

/**
 * Clean inline SVG vector icon library for FilzaLock (crisp at all DPI scales).
 */
public final class Icons {
    public static final String PURPLE = "#A970E8";
    public static final String LAVENDER = "#C9A8F5";
    public static final String TEXT = "#F2EDF8";
    public static final String MUTED = "#A69BAD";
    public static final String SUCCESS = "#58B380";
    public static final String WARNING = "#D9A441";
    public static final String DANGER = "#D16679";

    public static final String DASHBOARD = "M3 3h8v8H3V3zm10 0h8v5h-8V3zm0 7h8v11h-8V10zM3 13h8v8H3v-8z";
    public static final String LOCK = "M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2h1zm2 0h6V7a3 3 0 0 0-6 0v3zm3 4a1.5 1.5 0 0 0-1 2.6V19h2v-2.4A1.5 1.5 0 0 0 12 14z";
    public static final String UNLOCK = "M7 10V7a5 5 0 0 1 9.9-1h-2.1A3 3 0 0 0 9 7v3h9a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2h1zm5 4a1.5 1.5 0 0 0-1 2.6V19h2v-2.4A1.5 1.5 0 0 0 12 14z";
    public static final String VAULT = "M12 2L2 7l10 5 10-5-10-5zM2 12l10 5 10-5M2 17l10 5 10-5";
    public static final String SHIELD = "M12 2L4 5v6.1C4 16.2 7.4 20.9 12 22c4.6-1.1 8-5.8 8-10.9V5l-8-3zm0 2.2L18 6.5v4.6c0 4.1-2.5 7.9-6 8.9-3.5-1-6-4.8-6-8.9V6.5l6-2.3z";
    public static final String FOLDER = "M10 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-8l-2-2z";
    public static final String FILE = "M6 2h8l6 6v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zm7 1.5V9h5.5L13 3.5z";
    public static final String HISTORY = "M12 4a8 8 0 1 1-7.75 6H2.1A10 10 0 1 0 12 2v2zm-1 3v6l5 3 1-1.7-4-2.3V7h-2z";
    public static final String SETTINGS = "M12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zm9.4 4.5l-1.9.7a7.8 7.8 0 0 1-.8 1.9l.9 1.8-2.1 2.1-1.8-.9a7.8 7.8 0 0 1-1.9.8L13 21.4h-3l-.7-1.9a7.8 7.8 0 0 1-1.9-.8l-1.8.9-2.1-2.1.9-1.8a7.8 7.8 0 0 1-.8-1.9L1.6 13v-3l1.9-.7a7.8 7.8 0 0 1 .8-1.9l-.9-1.8L5.5 3.5l1.8.9a7.8 7.8 0 0 1 1.9-.8L10 1.6h3l.7 1.9a7.8 7.8 0 0 1 1.9.8l1.8-.9 2.1 2.1-.9 1.8a7.8 7.8 0 0 1 .8 1.9l1.9.7v3z";
    public static final String INFO = "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z";
    public static final String KEY = "M14 2a6 6 0 0 0-5.2 9L2 17.8V22h4.2l1.8-1.8v-2H10v-2h2l1.4-1.4A6 6 0 1 0 14 2zm1.5 3.5a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3z";
    public static final String COPY = "M8 4h10a2 2 0 0 1 2 2v12h-2V6H8V4zM4 8h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V10a2 2 0 0 1 2-2zm0 2v10h10V10H4z";
    public static final String DOWNLOAD = "M12 3v12m0 0l-4-4m4 4l4-4M4 19h16";
    public static final String EYE = "M12 5C6.5 5 2 9.5 1 12c1 2.5 5.5 7 11 7s10-4.5 11-7c-1-2.5-5.5-7-11-7zm0 11a4 4 0 1 1 0-8 4 4 0 0 1 0 8zm0-6a2 2 0 1 0 0 4 2 2 0 0 0 0-4z";
    public static final String EYE_OFF = "M3 3l18 18-1.4 1.4-3.1-3.1A10.7 10.7 0 0 1 12 19C6.5 19 2 14.5 1 12a15.3 15.3 0 0 1 4.4-5.4L1.6 4.4 3 3zm9 4a5 5 0 0 1 5 5 5 5 0 0 1-.4 1.9l-6.5-6.5A5 5 0 0 1 12 7z";
    public static final String PLUS = "M11 4h2v7h7v2h-7v7h-2v-7H4v-2h7V4z";
    public static final String SEARCH = "M10 3a7 7 0 1 1-4.3 12.5L2 19.2 3.4 20.6l3.7-3.7A7 7 0 0 1 10 3zm0 2a5 5 0 1 0 0 10 5 5 0 0 0 0-10z";
    public static final String CHECK = "M5 13l4 4L19 7";
    public static final String ALERT = "M12 3L2 20h20L12 3zm1 13h-2v-2h2v2zm0-4h-2V8h2v4z";
    public static final String REFRESH = "M20 12a8 8 0 1 1-2.3-5.7L20 4v6h-6l2.3-2.3A6 6 0 1 0 18 12h2z";
    public static final String TRASH = "M9 3h6l1 2h4v2H4V5h4l1-2zm-2 6h2v9H7V9zm4 0h2v9h-2V9zm4 0h2v9h-2V9zM5 7h14v12a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V7z";
    public static final String LOGOUT = "M14 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4v-2h4V5h-4V3zM10 17l5-5-5-5v3H3v4h7v3z";
    public static final String MORE = "M5 10a2 2 0 1 1 0 4 2 2 0 0 1 0-4zm7 0a2 2 0 1 1 0 4 2 2 0 0 1 0-4zm7 0a2 2 0 1 1 0 4 2 2 0 0 1 0-4z";

    private Icons() {}

    public static Node fill(String pathData, double size, String hexColor) {
        SVGPath svg = new SVGPath();
        svg.setContent(pathData);
        svg.setFill(Color.web(hexColor));
        double scale = size / 24.0;
        svg.setScaleX(scale);
        svg.setScaleY(scale);
        javafx.scene.layout.StackPane wrap = new javafx.scene.layout.StackPane(svg);
        wrap.setMinSize(size, size);
        wrap.setMaxSize(size, size);
        wrap.setPrefSize(size, size);
        return wrap;
    }

    public static Node stroke(String pathData, double size, String hexColor, double strokeWidth) {
        SVGPath svg = new SVGPath();
        svg.setContent(pathData);
        svg.setFill(Color.TRANSPARENT);
        svg.setStroke(Color.web(hexColor));
        svg.setStrokeWidth(strokeWidth);
        svg.setStrokeLineCap(javafx.scene.shape.StrokeLineCap.ROUND);
        svg.setStrokeLineJoin(javafx.scene.shape.StrokeLineJoin.ROUND);
        double scale = size / 24.0;
        svg.setScaleX(scale);
        svg.setScaleY(scale);
        javafx.scene.layout.StackPane wrap = new javafx.scene.layout.StackPane(svg);
        wrap.setMinSize(size, size);
        wrap.setMaxSize(size, size);
        wrap.setPrefSize(size, size);
        return wrap;
    }
}
