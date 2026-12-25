package org.mhatta.orchid.mcp;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.nodes.Node;
import org.jsoup.nodes.TextNode;
import org.jsoup.select.NodeTraversor;
import org.jsoup.select.NodeVisitor;

/**
 * Turns fetched content into text for a language model, and cleans it.
 *
 * <p>The text of a page is data written by whoever controls the page.  Besides
 * what anyone can read, a page can carry text a reader does not see: in
 * scripts, in hidden elements, or in characters that do not print.  Only the
 * text a browser would show is kept, and characters that are invisible or
 * reorder the text (bidirectional controls, zero-width characters, Unicode
 * tag characters, which can spell out whole instructions invisibly) are
 * removed.  That narrows prompt injection; it cannot stop it, which is why
 * the result is also marked as untrusted (see {@link Tools}).
 */
public final class Text {

    private Text() {}

    /*
     * Elements whose text a browser does not show, as far as the markup
     * itself says (C18): hiding by a style sheet's class, by placing the
     * text off the screen or by its colour is not seen without rendering
     * the page.
     */
    private static final String HIDDEN = "script, style, noscript, template, head, svg, math, iframe, object, embed, "
            + "[hidden], [aria-hidden=true], [style~=(?i)display\\s*:\\s*none], [style~=(?i)visibility\\s*:\\s*hidden], "
            + "[style~=(?i)(^|;|\\s)font-size\\s*:\\s*0+(\\.0+)?(px|em|rem|pt|%)?\\s*(;|!|$)], "
            + "[style~=(?i)(^|;|\\s)opacity\\s*:\\s*0+(\\.0+)?\\s*(;|!|$)]";

    private static final String BLOCKS = "address article aside blockquote br dd details dialog div dl dt fieldset "
            + "figcaption figure footer form h1 h2 h3 h4 h5 h6 header hr li main nav ol p pre section summary "
            + "table tbody td tfoot th thead tr ul";

    /** The visible text of an HTML document, with line breaks between blocks, and its title. */
    public static String[] htmlToText(byte[] body, String charset, String baseUri) {
        final Document doc = Jsoup.parse(new String(body, java.nio.charset.Charset.forName(charset)), baseUri);
        final String title = doc.title();
        doc.select(HIDDEN).remove();
        final StringBuilder out = new StringBuilder();
        final java.util.Set<String> blocks = new java.util.HashSet<>(java.util.Arrays.asList(BLOCKS.split(" ")));
        NodeTraversor.traverse(new NodeVisitor() {
            @Override
            public void head(Node node, int depth) {
                if (node instanceof TextNode) {
                    final TextNode t = (TextNode) node;
                    final Node parent = t.parent();
                    final boolean pre = parent instanceof Element && ((Element) parent).normalName().equals("pre");
                    out.append(pre ? t.getWholeText() : t.text());
                } else if (node instanceof Element) {
                    final Element e = (Element) node;
                    if (blocks.contains(e.normalName())) {
                        newline(out);
                    }
                    if (e.normalName().equals("li")) {
                        out.append("- ");
                    }
                }
            }

            @Override
            public void tail(Node node, int depth) {
                if (node instanceof Element && blocks.contains(((Element) node).normalName())) {
                    newline(out);
                } else if (node instanceof Element && ((Element) node).normalName().equals("a")) {
                    // Keep where links go: the agent may want to follow one
                    final String href = ((Element) node).absUrl("href");
                    if (href.startsWith("http://") || href.startsWith("https://")) {
                        out.append(" <").append(href).append('>');
                    }
                }
            }
        }, doc.body() != null ? doc.body() : doc);
        return new String[] { sanitize(title), sanitize(collapse(out.toString())) };
    }

    private static void newline(StringBuilder out) {
        if (out.length() > 0 && out.charAt(out.length() - 1) != '\n') {
            out.append('\n');
        }
    }

    /* At most one blank line in a row, no blanks at the ends of lines */
    static String collapse(String s) {
        final StringBuilder out = new StringBuilder(s.length());
        int newlines = 0;
        for (String line : s.split("\n", -1)) {
            final String t = line.replaceAll("[ \\t\\u00A0]+", " ").strip();
            if (t.isEmpty()) {
                newlines++;
                continue;
            }
            if (out.length() > 0) {
                out.append(newlines > 0 ? "\n\n" : "\n");
            }
            out.append(t);
            newlines = 0;
        }
        return out.toString();
    }

    /**
     * Removes what does not print: control characters other than tab and
     * newline, bidirectional controls, zero-width characters, the byte order
     * mark, Unicode tag characters and private-use characters.
     */
    public static String sanitize(String s) {
        if (s == null) {
            return "";
        }
        final StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); ) {
            final int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if (isInvisible(cp)) {
                continue;
            }
            out.appendCodePoint(cp == '\r' ? '\n' : cp);
        }
        return out.toString();
    }

    static boolean isInvisible(int cp) {
        if (cp == '\n' || cp == '\t') {
            return false;
        }
        if (cp == '\r') {
            return false; // turned into \n
        }
        if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) {
            return true;                                        // C0, DEL, C1
        }
        if (cp == 0xAD || cp == 0x034F || cp == 0x061C || cp == 0x115F || cp == 0x1160
                || cp == 0x17B4 || cp == 0x17B5 || cp == 0x180E || cp == 0x3164 || cp == 0xFFA0) {
            return true;                                        // soft hyphen, fillers, invisible marks
        }
        if ((cp >= 0x200B && cp <= 0x200F) || (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2060 && cp <= 0x206F) || cp == 0xFEFF) {
            return true;                                        // zero-width, bidi, invisible operators, BOM
        }
        if (cp >= 0xFE00 && cp <= 0xFE0F) {
            return true;                                        // variation selectors
        }
        if (cp >= 0xE0000 && cp <= 0xE0FFF) {
            return true;                                        // tag characters, variation selectors supplement
        }
        final int type = Character.getType(cp);
        return type == Character.PRIVATE_USE || type == Character.SURROGATE || type == Character.UNASSIGNED;
    }

    /** At most max characters, cut at a code point boundary; {@code s} unchanged when shorter. */
    public static String clip(String s, int max) {
        if (s.length() <= max) {
            return s;
        }
        int end = max;
        if (Character.isHighSurrogate(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(0, end) + "…";
    }
}
